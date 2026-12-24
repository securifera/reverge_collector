"""Job-scoped HTTP capture orchestration for collector subprocesses.

One forked ``reverge-proxify`` process and one private ProxyChains
configuration are created for a shell or Python job.  The proxy writes bounded
HTTP observations to JSONL and publishes a small readiness JSON file.  Capture
failures are intentionally non-fatal so an unavailable optional binary never
prevents the requested job from running.
"""

import contextlib
import ipaddress
import json
import logging
import os
import re
import shlex
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
from contextvars import ContextVar
from pathlib import Path
from typing import Dict, Iterable, Optional, Sequence
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

# Keep the derivative's command-line contract in one place.  The fork and
# install step can change these constants without touching lifecycle code.
_HTTP_ADDR_FLAG = '-http-addr'
_CONFIG_DIRECTORY_FLAG = '-config-directory'
_OBSERVATIONS_FLAG = '-observations'
_READY_FILE_FLAG = '-ready-file'
_OUT_CA_FLAG = '-out-ca'

_DEFAULT_CONFIG_DIR = '/etc/reverge-proxify'
_DEFAULT_CA_CERT = '/usr/local/share/ca-certificates/reverge-proxify.crt'
_DEFAULT_PROXIFY_BIN = '/usr/local/bin/reverge-proxify'
_DEFAULT_PROXYCHAINS_BIN = '/usr/bin/proxychains4'
_CA_CERT_NAME = 'cacert.pem'
_CA_KEY_NAME = 'cakey.pem'
_MAX_CA_MATERIAL_BYTES = 64 * 1024
_MAX_READY_FILE_BYTES = 16 * 1024
_MAX_CAPTURE_FILE_BYTES = 4 * 1024 * 1024
_MAX_OBSERVATION_LINE_BYTES = 64 * 1024
_MAX_OBSERVATIONS = 256
_MAX_TECHNOLOGIES = 64

_CA_ENV_NAMES = (
    'SSL_CERT_FILE',
    'REQUESTS_CA_BUNDLE',
    'CURL_CA_BUNDLE',
    'GIT_SSL_CAINFO',
    'NODE_EXTRA_CA_CERTS',
    'AWS_CA_BUNDLE',
)
_DETECTOR_DIGEST = re.compile(r'[0-9a-f]{64}')

# Kernel allocation plus this in-process set prevents two concurrent collector
# jobs from selecting the same just-released ephemeral port.
_PORT_LOCK = threading.Lock()
_ACTIVE_PORTS = set()
_ACTIVE_HTTP_CAPTURE = ContextVar('reverge_active_http_capture', default=None)


def get_active_http_capture():
    """Return the enabled capture inherited by the current execution context."""
    capture = _ACTIVE_HTTP_CAPTURE.get()
    if capture is None or not capture.enabled:
        return None
    return capture


@contextlib.contextmanager
def activate_http_capture(capture):
    """Temporarily install an existing capture in the current context."""
    token = _ACTIVE_HTTP_CAPTURE.set(capture)
    try:
        yield capture
    finally:
        _ACTIVE_HTTP_CAPTURE.reset(token)


def _allocate_loopback_port() -> int:
    with _PORT_LOCK:
        for _ in range(32):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                reservation.bind(('127.0.0.1', 0))
                port = reservation.getsockname()[1]
            if port not in _ACTIVE_PORTS:
                _ACTIVE_PORTS.add(port)
                return port
    raise OSError('could not allocate an unused loopback port')


def _release_loopback_port(port: Optional[int]) -> None:
    if port is None:
        return
    with _PORT_LOCK:
        _ACTIVE_PORTS.discard(port)


def _without_proxy_environment(source: Dict[str, str]) -> Dict[str, str]:
    """Copy an environment without inherited proxy and CA overrides."""
    clean = {}
    ca_names = {name.lower() for name in _CA_ENV_NAMES}
    for name, value in source.items():
        lowered = name.lower()
        if lowered.endswith('_proxy') or lowered in ca_names:
            continue
        clean[name] = value
    return clean


def _bounded_text(value, limit: int) -> Optional[str]:
    if not isinstance(value, str) or not value or len(value.encode('utf-8')) > limit:
        return None
    return value if value.isprintable() else None


def _normalize_url(value) -> Optional[str]:
    if not isinstance(value, str) or not value or len(value) > 4096:
        return None
    if any(ord(char) < 32 for char in value):
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.port == 0:
            return None
    except ValueError:
        return None
    return value


def _normalize_technologies(value: dict) -> dict:
    technologies = value.get('technologies')
    detector = value.get('technology_detector')
    if not isinstance(technologies, list) or not isinstance(detector, dict):
        return {}

    version = _bounded_text(detector.get('version'), 64)
    digest = detector.get('ruleset_sha256')
    if (
        detector.get('engine') != 'wappalyzergo'
        or version is None
        or not isinstance(digest, str)
        or _DETECTOR_DIGEST.fullmatch(digest) is None
    ):
        return {}

    normalized = []
    for technology in technologies[:_MAX_TECHNOLOGIES]:
        if not isinstance(technology, dict):
            continue
        product = _bounded_text(technology.get('product'), 256)
        if product is None:
            continue
        item = {'product': product}
        for field, limit in (('version', 64), ('cpe', 512)):
            field_value = _bounded_text(technology.get(field), limit)
            if field_value is not None:
                item[field] = field_value
        normalized.append(item)

    return {
        'technologies': normalized,
        'technology_detector': {
            'engine': 'wappalyzergo',
            'version': version,
            'ruleset_sha256': digest,
        },
    }


def _normalize_observation(value) -> Optional[dict]:
    """Validate the bounded v1 observation contract before returning it."""
    if not isinstance(value, dict) or type(value.get('version')) is not int:
        return None
    status = value.get('status')
    if value['version'] != 1 or type(status) is not int or not 100 <= status <= 599:
        return None

    requested_url = _normalize_url(value.get('requested_url'))
    effective_url = _normalize_url(value.get('effective_url'))
    if requested_url is None or effective_url is None:
        return None
    normalized = {
        'version': 1,
        'requested_url': requested_url,
        'effective_url': effective_url,
        'status': status,
    }

    peer = value.get('peer_ipv4')
    if isinstance(peer, str):
        with contextlib.suppress(ValueError):
            normalized['peer_ipv4'] = str(ipaddress.IPv4Address(peer))

    host = _bounded_text(value.get('effective_host_header'), 255)
    if host is not None:
        normalized['effective_host_header'] = host

    content_length = value.get('content_length')
    if type(content_length) is int and 0 <= content_length <= 2_147_483_647:
        normalized['content_length'] = content_length

    method = value.get('method')
    if isinstance(method, str) and re.fullmatch(r'[A-Z]{1,32}', method):
        normalized['method'] = method

    normalized.update(_normalize_technologies(value))
    return normalized


def _safe_summary_integer(value) -> int:
    return value if type(value) is int and value >= 0 else 0


class HttpCapture:
    """Own a job's local proxy, environment, observations, and cleanup."""

    def __init__(
        self,
        *,
        base_environment: Optional[Dict[str, str]] = None,
        proxify_path: Optional[str] = None,
        proxychains_path: Optional[str] = None,
        config_directory: Optional[str] = None,
        ca_cert_path: Optional[str] = None,
        ephemeral_ca: Optional[bool] = None,
        startup_timeout: float = 5.0,
        shutdown_timeout: float = 2.0,
    ):
        self._base_environment = dict(os.environ if base_environment is None else base_environment)
        self._requested_proxify_path = proxify_path or os.environ.get(
            'REVERGE_PROXIFY_BIN', _DEFAULT_PROXIFY_BIN
        )
        self._requested_proxychains_path = proxychains_path or os.environ.get(
            'REVERGE_PROXYCHAINS_BIN', _DEFAULT_PROXYCHAINS_BIN
        )
        configured_directory = config_directory or os.environ.get('REVERGE_PROXIFY_CONFIG_DIR')
        configured_ca_cert = ca_cert_path or os.environ.get('REVERGE_PROXIFY_CA_CERT')
        # The safe default is one CA per job. Synack collectors can run as an
        # unprivileged, ephemeral OS user, which must not be granted access to
        # the long-lived interception key under /etc/reverge-proxify. Explicit
        # paths retain the provisioned-CA mode for controlled deployments and
        # backwards-compatible embedding/tests.
        self._ephemeral_ca = (
            configured_directory is None and configured_ca_cert is None
            if ephemeral_ca is None
            else bool(ephemeral_ca)
        )
        self._config_directory = configured_directory or _DEFAULT_CONFIG_DIR
        self._ca_cert_path = configured_ca_cert or _DEFAULT_CA_CERT
        self._startup_timeout = max(float(startup_timeout), 0.05)
        self._shutdown_timeout = max(float(shutdown_timeout), 0.05)

        self._temporary_directory = None
        self._observation_path: Optional[Path] = None
        self._ready_path: Optional[Path] = None
        self._proxychains_config_path: Optional[Path] = None
        self._log_handle = None
        self._process: Optional[subprocess.Popen] = None
        self._proxy_port: Optional[int] = None
        self._engine_version: Optional[str] = None
        self._proxify_path: Optional[str] = None
        self._activation_token = None
        self._capture_environment = {}
        self._environment = dict(self._base_environment)
        self._argv_prefix = ()
        self._observations = []
        self._closed = False
        self._summary = {
            'status': 'unavailable',
            'engine': 'reverge-proxify',
            'captured': 0,
            'dropped': 0,
            'truncated': False,
        }

    @property
    def enabled(self) -> bool:
        return self._summary.get('status') == 'active'

    @property
    def environment(self) -> Dict[str, str]:
        return dict(self._environment)

    @property
    def env(self) -> Dict[str, str]:
        """Short alias for subprocess call sites."""
        return self.environment

    @property
    def argv_prefix(self) -> Sequence[str]:
        return self._argv_prefix

    @property
    def proxy_port(self) -> Optional[int]:
        return self._proxy_port

    @property
    def proxychains_config_path(self) -> Optional[str]:
        if self._proxychains_config_path is None:
            return None
        return str(self._proxychains_config_path)

    @property
    def observations(self) -> list:
        return list(self._observations)

    @property
    def summary(self) -> dict:
        return dict(self._summary)

    def wrap_argv(self, argv: Iterable[str]) -> list:
        command = list(argv)
        # Scanner commands commonly start with sudo. ProxyChains must execute
        # after the setuid boundary or sudo will discard its LD_PRELOAD state.
        # Reapply only the bounded capture variables there as well, since
        # static Go clients rely on HTTP(S)_PROXY and sudo normally removes it.
        if command and os.path.basename(command[0]) == 'sudo':
            capture_assignments = [
                '%s=%s' % (name, value) for name, value in self._capture_environment.items()
            ]
            return [
                command[0],
                '/usr/bin/env',
                *capture_assignments,
                *self._argv_prefix,
                *command[1:],
            ]
        return [*self._argv_prefix, *command]

    def environment_for(self, source: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """Apply this capture's proxy and CA variables to a process environment."""
        original = self._base_environment if source is None else source
        if not self.enabled:
            return dict(original)
        environment = _without_proxy_environment(original)
        environment.update(self._capture_environment)
        return environment

    def is_proxy_command(self, command, *, use_shell: bool = False) -> bool:
        """Whether a command is the capture proxy itself and must stay direct."""
        if isinstance(command, str):
            candidates = [command]
        else:
            candidates = [str(value) for value in command]
        if use_shell and candidates:
            with contextlib.suppress(ValueError):
                candidates = shlex.split(candidates[0])

        proxy_name = os.path.basename(self._proxify_path or 'reverge-proxify')
        return any(os.path.basename(candidate) == proxy_name for candidate in candidates[:8])

    @staticmethod
    def _resolve_binary(requested: Optional[str]) -> Optional[str]:
        if (
            requested
            and os.path.isabs(requested)
            and os.path.isfile(requested)
            and os.access(requested, os.X_OK)
        ):
            return requested
        return None

    def __enter__(self):
        proxify_path = self._resolve_binary(self._requested_proxify_path)
        if proxify_path is None:
            self._summary['reason'] = 'reverge_proxify_unavailable'
            return self
        self._proxify_path = proxify_path
        proxychains_path = self._resolve_binary(self._requested_proxychains_path)
        if proxychains_path is None:
            self._summary['reason'] = 'proxychains4_unavailable'
            return self
        if self._ephemeral_ca is False and (
            not os.path.isfile(self._ca_cert_path) or not os.access(self._ca_cert_path, os.R_OK)
        ):
            self._summary['reason'] = 'ca_certificate_unavailable'
            return self

        self._temporary_directory = tempfile.TemporaryDirectory(prefix='reverge-http-capture-')
        temporary_path = Path(self._temporary_directory.name)
        self._observation_path = temporary_path / 'observations.jsonl'
        self._ready_path = temporary_path / 'ready.json'
        self._proxychains_config_path = temporary_path / 'proxychains.conf'
        log_path = temporary_path / 'proxify.log'

        try:
            self._log_handle = open(log_path, 'w', encoding='utf-8')
            if self._ephemeral_ca and not self._initialize_ephemeral_ca(temporary_path):
                return self

            self._proxy_port = _allocate_loopback_port()
            command = [
                proxify_path,
                _HTTP_ADDR_FLAG,
                '127.0.0.1:%d' % self._proxy_port,
                _CONFIG_DIRECTORY_FLAG,
                self._config_directory,
                _OBSERVATIONS_FLAG,
                str(self._observation_path),
                _READY_FILE_FLAG,
                str(self._ready_path),
            ]
            self._process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=self._log_handle,
                stderr=subprocess.STDOUT,
                env=_without_proxy_environment(self._base_environment),
                start_new_session=True,
            )
            ready = self._wait_until_ready()
            if ready is None:
                self._summary['reason'] = 'proxy_startup_timeout'
                self._stop_process()
                return self
            if ready is False:
                self._summary['reason'] = 'proxy_exited_before_ready'
                self._stop_process()
                return self

            self._write_proxychains_config()
            proxy_url = 'http://127.0.0.1:%d' % self._proxy_port
            environment = _without_proxy_environment(self._base_environment)
            self._capture_environment = {
                'HTTP_PROXY': proxy_url,
                'HTTPS_PROXY': proxy_url,
                'http_proxy': proxy_url,
                'https_proxy': proxy_url,
            }
            for name in _CA_ENV_NAMES:
                self._capture_environment[name] = self._ca_cert_path
            environment.update(self._capture_environment)
            self._environment = environment
            self._argv_prefix = (
                proxychains_path,
                '-q',
                '-f',
                str(self._proxychains_config_path),
            )
            self._summary['status'] = 'active'
            if self._engine_version:
                self._summary['version'] = self._engine_version
            self._activation_token = _ACTIVE_HTTP_CAPTURE.set(self)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            logger.warning('Could not start job HTTP capture: %s', type(exc).__name__)
            self._summary['reason'] = 'proxy_start_failed'
            self._stop_process()
        return self

    @staticmethod
    def _valid_ca_material(path: Path) -> bool:
        """Accept only a small, non-symlink regular file owned by this job."""
        try:
            metadata = path.lstat()
        except OSError:
            return False
        return (
            stat.S_ISREG(metadata.st_mode)
            and not stat.S_ISLNK(metadata.st_mode)
            and metadata.st_uid == os.geteuid()
            and 0 < metadata.st_size <= _MAX_CA_MATERIAL_BYTES
        )

    def _initialize_ephemeral_ca(self, temporary_path: Path) -> bool:
        """Generate CA material private to this capture's temporary directory.

        The command being observed runs with the same OS identity as the
        collector and may therefore read its own short-lived key. It never gets
        access to the persistent, system-trusted key. The whole directory is
        deleted by ``close`` after the job finishes.
        """
        config_path = temporary_path / 'ca'
        exported_cert = temporary_path / 'ca.crt'
        try:
            config_path.mkdir(mode=0o700)
            completed = subprocess.run(
                [
                    self._proxify_path,
                    _CONFIG_DIRECTORY_FLAG,
                    str(config_path),
                    _OUT_CA_FLAG,
                    str(exported_cert),
                ],
                stdin=subprocess.DEVNULL,
                stdout=self._log_handle,
                stderr=subprocess.STDOUT,
                env=_without_proxy_environment(self._base_environment),
                timeout=self._startup_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            self._summary['reason'] = 'ca_initialization_timeout'
            return False
        except (OSError, subprocess.SubprocessError, ValueError):
            self._summary['reason'] = 'ca_initialization_failed'
            return False

        if completed.returncode != 0:
            self._summary['reason'] = 'ca_initialization_failed'
            return False

        config_cert = config_path / _CA_CERT_NAME
        config_key = config_path / _CA_KEY_NAME
        material = (config_cert, config_key, exported_cert)
        if not all(self._valid_ca_material(path) for path in material):
            self._summary['reason'] = 'ca_material_invalid'
            return False
        try:
            if config_cert.read_bytes() != exported_cert.read_bytes():
                self._summary['reason'] = 'ca_material_invalid'
                return False
            os.chmod(config_path, 0o700)
            os.chmod(config_key, 0o600)
            os.chmod(config_cert, 0o644)
            os.chmod(exported_cert, 0o644)
        except OSError:
            self._summary['reason'] = 'ca_material_invalid'
            return False

        self._config_directory = str(config_path)
        self._ca_cert_path = str(exported_cert)
        return True

    def _wait_until_ready(self) -> Optional[bool]:
        """Return True when ready, False on early exit, and None on timeout."""
        deadline = time.monotonic() + self._startup_timeout
        while time.monotonic() < deadline:
            if self._ready_path.is_file():
                try:
                    if self._ready_path.stat().st_size > _MAX_READY_FILE_BYTES:
                        return False
                    message = json.loads(self._ready_path.read_text(encoding='utf-8'))
                    if self._accept_ready_message(message):
                        return True
                except (OSError, UnicodeDecodeError, ValueError):
                    # The writer may still be replacing the file. Retry until
                    # timeout or process exit instead of treating a partial
                    # write as a permanent startup failure.
                    pass
            if self._process is not None and self._process.poll() is not None:
                return False
            time.sleep(0.02)
        return None

    def _accept_ready_message(self, message) -> bool:
        if not isinstance(message, dict) or message.get('type') not in (None, 'ready'):
            return False
        address = message.get('http_addr')
        if not isinstance(address, str) or len(address) > 64:
            return False
        try:
            parsed = urlsplit('//' + address)
            host = ipaddress.ip_address(parsed.hostname)
            port = parsed.port
        except (TypeError, ValueError):
            return False
        if host != ipaddress.IPv4Address('127.0.0.1') or port != self._proxy_port:
            return False
        version = _bounded_text(message.get('version'), 64)
        if version is not None:
            self._engine_version = version
        return True

    def _write_proxychains_config(self) -> None:
        content = (
            'strict_chain\n'
            'proxy_dns\n'
            'quiet_mode\n'
            'tcp_read_time_out 15000\n'
            'tcp_connect_time_out 8000\n'
            'localnet 127.0.0.1:%d/255.255.255.255\n'
            '[ProxyList]\n'
            'http 127.0.0.1 %d\n' % (self._proxy_port, self._proxy_port)
        )
        self._proxychains_config_path.write_text(content, encoding='utf-8')
        os.chmod(self._proxychains_config_path, 0o600)

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def close(self) -> None:
        """Stop the proxy, read its final JSONL, and remove temporary files."""
        if self._closed:
            return
        self._closed = True
        was_active = self._summary.get('status') == 'active'
        self._deactivate()
        if was_active:
            self._summary['status'] = 'closing'
        self._stop_process()
        if was_active:
            self._read_observations()
            if self._summary.get('status') == 'closing':
                self._summary['status'] = 'completed'
        self._cleanup_temporary_directory()
        _release_loopback_port(self._proxy_port)

    def _deactivate(self) -> None:
        if self._activation_token is None:
            return
        try:
            _ACTIVE_HTTP_CAPTURE.reset(self._activation_token)
        except ValueError:
            # A copied worker context can outlive the owner. Its lookup checks
            # ``enabled`` and stops returning this capture after close.
            pass
        self._activation_token = None

    def _stop_process(self) -> None:
        process = self._process
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGINT)
            except (OSError, ProcessLookupError):
                with contextlib.suppress(OSError):
                    process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=self._shutdown_timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (OSError, ProcessLookupError):
                    with contextlib.suppress(OSError):
                        process.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    process.wait(timeout=self._shutdown_timeout)
        if self._log_handle is not None:
            with contextlib.suppress(OSError):
                self._log_handle.close()
            self._log_handle = None

    def _read_observations(self) -> None:
        path = self._observation_path
        if path is None or not path.is_file():
            self._summary['status'] = 'failed'
            self._summary['reason'] = 'observation_file_unavailable'
            return

        dropped = 0
        truncated = False
        fork_summary = None
        total_bytes = 0
        observations = []
        try:
            with open(path, 'rb') as capture_file:
                for raw_line in capture_file:
                    total_bytes += len(raw_line)
                    if total_bytes > _MAX_CAPTURE_FILE_BYTES:
                        truncated = True
                        break
                    if len(raw_line) > _MAX_OBSERVATION_LINE_BYTES:
                        dropped += 1
                        continue
                    try:
                        record = json.loads(raw_line)
                    except (UnicodeDecodeError, ValueError):
                        dropped += 1
                        continue
                    if not isinstance(record, dict):
                        dropped += 1
                        continue
                    if record.get('type') == 'summary' or record.get('kind') == 'summary':
                        fork_summary = record
                        continue
                    candidate = (
                        record.get('observation')
                        if record.get('type') == 'http_observation'
                        else record
                    )
                    observation = _normalize_observation(candidate)
                    if observation is None:
                        dropped += 1
                        continue
                    if len(observations) == _MAX_OBSERVATIONS:
                        dropped += 1
                        truncated = True
                        continue
                    observations.append(observation)
        except OSError:
            self._summary['status'] = 'failed'
            self._summary['reason'] = 'observation_read_failed'

        if fork_summary is None:
            fork_summary = {}
            if self._summary.get('status') in ('active', 'closing'):
                self._summary['status'] = 'failed'
                self._summary['reason'] = 'capture_summary_missing'
        fork_dropped = _safe_summary_integer(fork_summary.get('dropped'))
        fork_deduplicated = _safe_summary_integer(fork_summary.get('deduplicated'))
        fork_reason = _bounded_text(fork_summary.get('reason'), 256)
        write_error = _bounded_text(fork_summary.get('write_error'), 256)

        self._observations = observations
        self._summary['captured'] = len(observations)
        self._summary['dropped'] = dropped + fork_dropped
        self._summary['deduplicated'] = fork_deduplicated
        self._summary['truncated'] = bool(truncated or fork_summary.get('truncated') is True)
        if fork_reason is not None and 'reason' not in self._summary:
            self._summary['reason'] = fork_reason
        if write_error is not None:
            self._summary['status'] = 'failed'
            self._summary['reason'] = 'observation_write_failed'
            self._summary['write_error'] = write_error

    def _cleanup_temporary_directory(self) -> None:
        if self._temporary_directory is not None:
            self._temporary_directory.cleanup()
            self._temporary_directory = None

    def attach_result(self, result: dict) -> dict:
        """Attach capture metadata to an existing collector result in place."""
        if self._observations:
            result['http_observations'] = list(self._observations)
        result['http_capture'] = dict(self._summary)
        return result
