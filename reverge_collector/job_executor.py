"""
Job Executor — handles ad-hoc CollectorJob tasks.

Each job_type maps to a handler function that receives the parsed args
dict and returns a result dict with output_text, exit_code, output_type.
Handlers cover shell execution, file read/write, directory listing, and
Python script execution.
"""

import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import tempfile
from collections.abc import Mapping
from typing import Optional

import requests

from reverge_collector.http_capture import HttpCapture

logger = logging.getLogger(__name__)

# Cap on output returned to the server (64 KB).
_MAX_OUTPUT = 65536

# Hard ceiling on bytes returned by a single file_download request. Everything
# here has to be base64'd, JSON-encoded, compressed, AES-encrypted and pushed
# through the extender tunnel in one POST, so a caller wanting more than this
# walks `next_offset` and reassembles instead of stalling on one giant request.
_MAX_DOWNLOAD_BYTES = 4 * 1024 * 1024

# Block size for streaming whole-file hashing.
_HASH_BLOCK = 1024 * 1024

_FINGERPRINT_BODY_BYTES = 256 * 1024
_FINGERPRINT_HEADER_BYTES = 32 * 1024
_FINGERPRINT_INPUT_BYTES = 512 * 1024
_FINGERPRINT_OUTPUT_BYTES = 128 * 1024
_FINGERPRINT_TIMEOUT = 5


def _text_result_with_overflow(output_text: str, output_bytes: bytes, exit_code: int) -> dict:
    """Return a text result, preserving oversized output in the blob channel.

    ``output_text`` remains a bounded preview for existing UI and tool callers.
    When it would have been truncated, the complete, original bytes are sent in
    ``output_blob_b64``.  The API persists that in ``CollectorJobResult`` and
    exposes it to MCP as a ``collector-file://`` resource.
    """
    result = {
        'output_text': output_text if output_text else '(no output)',
        'exit_code': exit_code,
        'output_type': 'text',
    }
    if len(output_text) > _MAX_OUTPUT:
        result['output_text'] = output_text[:_MAX_OUTPUT] + '\n[output truncated]'
        result['output_blob_b64'] = base64.b64encode(output_bytes).decode()
    return result


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


def execute_shell(args: dict, capture: Optional[HttpCapture] = None) -> dict:
    """Run a shell command and capture combined stdout+stderr.

    The command may be supplied as a raw string (``command``) or, to avoid
    deep shell/JSON quote escaping, as base64 via ``command_b64``. When both
    are present ``command_b64`` wins.
    """
    timeout = args.get('timeout', 300)
    command_b64 = args.get('command_b64')
    if command_b64:
        try:
            command = base64.b64decode(command_b64, validate=True).decode('utf-8')
        except Exception as e:
            return {
                'output_text': '[ERROR] invalid command_b64: %s' % e,
                'exit_code': -1,
                'output_type': 'text',
            }
    else:
        command = args.get('command', '')
    try:
        if capture is not None and capture.enabled:
            proc = subprocess.run(
                capture.wrap_argv(['/bin/sh', '-c', command]),
                env=capture.environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
            )
        else:
            proc = subprocess.run(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
            )
        return _text_result_with_overflow(
            proc.stdout.decode('utf-8', errors='replace'), proc.stdout, proc.returncode
        )
    except subprocess.TimeoutExpired:
        return {
            'output_text': '[ERROR] command timed out after %ds' % timeout,
            'exit_code': -1,
            'output_type': 'text',
        }
    except Exception as e:
        return {
            'output_text': '[ERROR] %s' % e,
            'exit_code': -1,
            'output_type': 'text',
        }


def execute_python(args: dict, capture: Optional[HttpCapture] = None) -> dict:
    """Write a Python script to a temp file, execute it, return output.

    The script may be supplied as a raw string (``script``) or, to avoid
    deep JSON/quote escaping, as base64 via ``script_b64``. When both are
    present ``script_b64`` wins.
    """
    timeout = args.get('timeout', 300)
    script_b64 = args.get('script_b64')
    if script_b64:
        try:
            script = base64.b64decode(script_b64, validate=True).decode('utf-8')
        except Exception as e:
            return {
                'output_text': '[ERROR] invalid script_b64: %s' % e,
                'exit_code': -1,
                'output_type': 'text',
            }
    else:
        script = args.get('script', '')
    fd, script_path = tempfile.mkstemp(suffix='.py')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(script)
        command = ['python3', script_path]
        if capture is not None and capture.enabled:
            command = capture.wrap_argv(command)
        proc = subprocess.run(
            command,
            env=capture.environment if capture is not None and capture.enabled else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
        output = proc.stdout.decode('utf-8', errors='replace')
        if len(output) > _MAX_OUTPUT:
            output = output[:_MAX_OUTPUT] + '\n[output truncated]'
        return {
            'output_text': output if output else '(no output)',
            'exit_code': proc.returncode,
            'output_type': 'text',
        }
    except subprocess.TimeoutExpired:
        return {
            'output_text': '[ERROR] script timed out after %ds' % timeout,
            'exit_code': -1,
            'output_type': 'text',
        }
    except Exception as e:
        return {
            'output_text': '[ERROR] %s' % e,
            'exit_code': -1,
            'output_type': 'text',
        }
    finally:
        try:
            os.unlink(script_path)
        except OSError:
            pass


def execute_file_upload(args: dict) -> dict:
    """Decode base64 content and write to remote_path on the collector."""
    remote_path = args.get('remote_path', '')
    content_b64 = args.get('content_b64', '')
    try:
        parent = os.path.dirname(os.path.abspath(remote_path))
        os.makedirs(parent, exist_ok=True)
        data = base64.b64decode(content_b64)
        with open(remote_path, 'wb') as f:
            f.write(data)
        return {
            'output_text': 'wrote %d bytes to %s' % (len(data), remote_path),
            'exit_code': 0,
            'output_type': 'text',
        }
    except Exception as e:
        return {
            'output_text': '[ERROR] %s' % e,
            'exit_code': -1,
            'output_type': 'text',
        }


def _coerce_byte_count(value, name: str, default: int) -> int:
    """Parse an offset/length argument, rejecting junk instead of guessing."""
    if value is None:
        return default
    try:
        count = int(value)
    except (TypeError, ValueError):
        raise ValueError('%s must be an integer, got %r' % (name, value)) from None
    if count < 0:
        raise ValueError('%s must not be negative, got %d' % (name, count))
    return count


def _hash_file(path: str) -> str:
    """SHA-256 of a whole file, streamed so a large archive stays off the heap."""
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(_HASH_BLOCK), b''):
            digest.update(block)
    return digest.hexdigest()


def execute_file_download(args: dict) -> dict:
    """Read a file — or one byte range of it — and return it as a base64 blob.

    The bytes always travel in ``output_blob_b64``. ``output_text`` is a UTF-8
    preview only when the chunk actually decodes as UTF-8; binary content gets a
    one-line summary instead. It used to be decoded with ``errors='replace'``,
    which turned an archive into kilobytes of U+FFFD that read like the file's
    content to anything consuming ``output_text`` — a caller could reassemble
    that mojibake and never notice the intact base64 in the same response.

    Large files are pulled in verifiable pieces by walking ``next_offset``
    rather than in one oversized POST: the whole-file response has to be
    encrypted, compressed and pushed through the extender tunnel in a single
    request, which is what stalls on multi-megabyte archives.

    Args:
        remote_path (str): File to read.
        offset (int): Byte offset to start at. Default 0.
        length (int): Maximum bytes to return, clamped to ``_MAX_DOWNLOAD_BYTES``.
            Defaults to the rest of the file (still clamped). Pass 0 to fetch no
            bytes at all — useful with ``include_file_sha256`` to get the digest
            and size before deciding how to chunk.
        include_file_sha256 (bool): Also stream-hash the entire file. Implied
            when the returned chunk covers the whole file (it is free then).

    Returns:
        dict: ``output_blob_b64`` (the chunk), ``sha256`` (digest of the chunk),
        ``file_size``, ``offset``, ``bytes_returned``, ``next_offset``, ``eof``,
        and ``file_sha256`` when computed. ``eof`` is False whenever bytes
        remain — truncation is reported, never silent.
    """
    remote_path = args.get('remote_path', '')
    try:
        offset = _coerce_byte_count(args.get('offset'), 'offset', 0)
        length = _coerce_byte_count(args.get('length'), 'length', _MAX_DOWNLOAD_BYTES)
        length = min(length, _MAX_DOWNLOAD_BYTES)

        file_size = os.path.getsize(remote_path)
        with open(remote_path, 'rb') as f:
            f.seek(offset)
            data = f.read(length)

        bytes_returned = len(data)
        next_offset = offset + bytes_returned
        eof = next_offset >= file_size

        result = {
            'output_blob_b64': base64.b64encode(data).decode(),
            'sha256': hashlib.sha256(data).hexdigest(),
            'file_size': file_size,
            'offset': offset,
            'bytes_returned': bytes_returned,
            'next_offset': next_offset,
            'eof': eof,
            'exit_code': 0,
            'output_type': 'binary',
        }

        # Whole file in one chunk: its digest IS the file digest, no re-read.
        if offset == 0 and eof:
            result['file_sha256'] = result['sha256']
        elif args.get('include_file_sha256'):
            result['file_sha256'] = _hash_file(remote_path)

        # Text preview only when the bytes really are text. Anything else gets
        # metadata, so no consumer can mistake a lossy decode for the content.
        try:
            result['output_text'] = data.decode('utf-8')[:_MAX_OUTPUT]
        except UnicodeDecodeError:
            result['output_text'] = (
                'binary file %s: %d byte(s) of %d at offset %d '
                '(sha256=%s, eof=%s) — bytes are in output_blob_b64'
                % (
                    remote_path,
                    bytes_returned,
                    file_size,
                    offset,
                    result['sha256'],
                    eof,
                )
            )

        return result
    except ValueError as e:
        return {
            'output_text': '[ERROR] %s' % e,
            'exit_code': -1,
            'output_type': 'text',
        }
    except FileNotFoundError:
        return {
            'output_text': '[ERROR] file not found: %s' % remote_path,
            'exit_code': -1,
            'output_type': 'text',
        }
    except Exception as e:
        return {
            'output_text': '[ERROR] %s' % e,
            'exit_code': -1,
            'output_type': 'text',
        }


def execute_directory_list(args: dict) -> dict:
    """List directory contents."""
    path = args.get('path', '.')
    try:
        entries = []
        for entry in sorted(os.scandir(path), key=lambda e: (e.is_file(), e.name)):
            kind = '[d]' if entry.is_dir() else '[f]'
            try:
                size = '  (%d bytes)' % entry.stat().st_size if entry.is_file() else ''
            except OSError:
                size = ''
            entries.append('%s %s%s' % (kind, entry.name, size))
        output = '\n'.join(entries) if entries else '(empty directory)'
        return {
            'output_text': output,
            'exit_code': 0,
            'output_type': 'text',
        }
    except FileNotFoundError:
        return {
            'output_text': '[ERROR] directory not found: %s' % path,
            'exit_code': -1,
            'output_type': 'text',
        }
    except Exception as e:
        return {
            'output_text': '[ERROR] %s' % e,
            'exit_code': -1,
            'output_type': 'text',
        }


def _direct_http_peer_ipv4(response, proxies) -> Optional[str]:
    """Read the direct peer before Requests consumes the response body."""
    try:
        if proxies is None or requests.utils.select_proxy(response.url, proxies):
            return None
        raw = response.raw
        sock = getattr(raw.connection, 'sock', None)
        if sock is None:
            # When the server closes the connection, http.client can detach the
            # socket from the connection while its response still holds it open.
            sock = raw._fp.fp.raw._sock
        if sock.family == socket.AF_INET:
            return str(ipaddress.IPv4Address(sock.getpeername()[0]))
    except (AttributeError, IndexError, OSError, TypeError, ValueError):
        # Socket access is best effort across HTTP transports and urllib3 versions.
        pass
    return None


def _fingerprint_headers(response) -> dict:
    """Keep repeated response headers within the detector's input budget."""
    raw_headers = getattr(getattr(response, 'raw', None), 'headers', None)
    use_raw_headers = isinstance(raw_headers, Mapping) and callable(
        getattr(raw_headers, 'getlist', None)
    )
    source = raw_headers if use_raw_headers else response.headers
    selected = {}
    remaining = _FINGERPRINT_HEADER_BYTES
    for name in source:
        if len(selected) == 128:
            break
        name_cost = len(name.encode('utf-8')) + 4
        values = source.getlist(name) if use_raw_headers else [source[name]]
        kept = []
        value_budget = remaining - name_cost
        for value in values:
            cost = len(value.encode('utf-8')) + 4
            if cost <= value_budget:
                kept.append(value)
                value_budget -= cost
        if kept:
            selected[name] = kept
            remaining = value_budget
    return selected


def _parse_http_fingerprints(stdout: bytes) -> Optional[dict]:
    if len(stdout) > _FINGERPRINT_OUTPUT_BYTES:
        return None
    result = json.loads(stdout)
    if not isinstance(result, dict):
        return None
    technologies = result.get('technologies')
    detector = result.get('technology_detector')
    if (
        not isinstance(technologies, list)
        or len(technologies) > 64
        or not isinstance(detector, dict)
    ):
        return None
    version = detector.get('version')
    digest = detector.get('ruleset_sha256')
    if (
        detector.get('engine') != 'wappalyzergo'
        or not isinstance(version, str)
        or not 0 < len(version) <= 64
        or not isinstance(digest, str)
        or re.fullmatch(r'[0-9a-f]{64}', digest) is None
    ):
        return None

    matches = []
    for entry in technologies:
        if not isinstance(entry, dict):
            return None
        product = entry.get('product')
        if (
            not isinstance(product, str)
            or not product.strip()
            or len(product.encode('utf-8')) > 256
        ):
            return None
        match = {'product': product}
        for field, limit in (('version', 64), ('cpe', 512)):
            value = entry.get(field)
            if isinstance(value, str) and 0 < len(value.encode('utf-8')) <= limit:
                match[field] = value
        matches.append(match)

    return {
        'technologies': matches,
        'technology_detector': {
            'engine': 'wappalyzergo',
            'version': version,
            'ruleset_sha256': digest,
        },
    }


def _fingerprint_http_response(response) -> Optional[dict]:
    """Analyze only the existing response using the local fingerprinting helper."""
    helper_path = shutil.which('reverge-http-fingerprint')
    if helper_path is None:
        return None
    try:
        media_type = response.headers.get('Content-Type', '').partition(';')[0].strip().lower()
        body = b''
        if (
            not media_type
            or media_type.startswith('text/')
            or media_type == 'application/xhtml+xml'
        ):
            body = response.content[:_FINGERPRINT_BODY_BYTES]
        payload = {
            'headers': _fingerprint_headers(response),
            'body_b64': base64.b64encode(body).decode('ascii'),
        }
        request_bytes = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode(
            'utf-8'
        )
        if len(request_bytes) > _FINGERPRINT_INPUT_BYTES:
            return None
        completed = subprocess.run(
            [helper_path],
            input=request_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=_FINGERPRINT_TIMEOUT,
            check=True,
        )
        return _parse_http_fingerprints(completed.stdout)
    except (
        AttributeError,
        OSError,
        RecursionError,
        subprocess.SubprocessError,
        TypeError,
        ValueError,
    ) as exc:
        logger.debug('HTTP technology fingerprinting failed (%s)', type(exc).__name__)
        return None


def _http_observation(requested_url, response, peer_ipv4) -> Optional[dict]:
    effective_url = getattr(response, 'url', None)
    if (
        not isinstance(requested_url, str)
        or not isinstance(effective_url, str)
        or not effective_url
    ):
        return None

    status = response.status_code
    if not isinstance(status, int) or not 100 <= status <= 599:
        return None
    observation = {
        'version': 1,
        'requested_url': requested_url,
        'effective_url': effective_url,
        'status': status,
    }
    if peer_ipv4 is not None:
        observation['peer_ipv4'] = peer_ipv4

    request_headers = getattr(getattr(response, 'request', None), 'headers', None)
    if request_headers is not None:
        host = request_headers.get('Host')
        if isinstance(host, str) and 0 < len(host) <= 255:
            observation['effective_host_header'] = host

    length = response.headers.get('Content-Length')
    if (
        isinstance(length, str)
        and len(length) <= 10
        and length.isascii()
        and length.isdecimal()
        and not response.headers.get('Transfer-Encoding')
    ):
        content_length = int(length)
        if content_length <= 2_147_483_647:
            observation['content_length'] = content_length
    fingerprints = _fingerprint_http_response(response)
    if fingerprints is not None:
        observation.update(fingerprints)
    return observation


def execute_http_request(args: dict) -> dict:
    """Make a single HTTP request and return status, headers, and body.

    Covers the common case where a test needs one HTTP call without the
    boilerplate of a full Python script. A completed request returns
    exit_code 0 regardless of HTTP status (a 404/500 is still a successful
    round-trip); only transport-level failures (connection refused,
    timeout, invalid URL) return exit_code -1.
    """
    url = args.get('url', '')
    if not url:
        return {
            'output_text': '[ERROR] url is required',
            'exit_code': -1,
            'output_type': 'text',
        }
    method = str(args.get('method', 'GET')).upper()
    headers = args.get('headers') or {}
    body_b64 = args.get('body_b64')
    if body_b64:
        try:
            body = base64.b64decode(body_b64, validate=True)
        except Exception as e:
            return {
                'output_text': '[ERROR] invalid body_b64: %s' % e,
                'exit_code': -1,
                'output_type': 'text',
            }
    else:
        body = args.get('body')
    timeout = args.get('timeout', 30)
    verify = args.get('verify', False)
    peer_ipv4 = None

    def observe_peer(response, **kwargs):
        nonlocal peer_ipv4
        # Requests calls the hook for each redirect hop. Replace the value on
        # every hop, including when the final connection has no direct peer.
        peer_ipv4 = _direct_http_peer_ipv4(response, kwargs.get('proxies'))

    try:
        resp = requests.request(
            method=method,
            url=url,
            headers=headers,
            data=body,
            timeout=timeout,
            verify=verify,
            hooks={'response': observe_peer},
        )
        header_lines = '\n'.join('%s: %s' % (k, v) for k, v in resp.headers.items())
        prefix = 'HTTP %d %s\n%s\n\n' % (
            resp.status_code,
            resp.reason or '',
            header_lines,
        )
        # Keep the familiar decoded display output, but preserve the actual
        # response bytes in an overflow blob.  This is important for a file
        # fetched via HTTP: ``resp.text`` can be lossy for binary responses.
        output = prefix + resp.text
        result = _text_result_with_overflow(output, prefix.encode('utf-8') + resp.content, 0)
        observation = _http_observation(url, resp, peer_ipv4)
        if observation is not None:
            result['http_observation'] = observation
        return result
    except Exception as e:
        return {
            'output_text': '[ERROR] %s' % e,
            'exit_code': -1,
            'output_type': 'text',
        }


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

HANDLERS = {
    'shell': execute_shell,
    'python': execute_python,
    'file_upload': execute_file_upload,
    'file_download': execute_file_download,
    'directory_list': execute_directory_list,
    'http_request': execute_http_request,
}


# Job types whose work happens entirely on the collector host — no packet ever
# leaves for the target.  The poller uses this to run them without moving the
# launchpoint off the extender (see ScheduledScanThread._process_local_job_batch).
# Anything not listed keeps the safe default of running target-connected.
COLLECTOR_LOCAL_JOB_TYPES = frozenset(
    {
        'file_upload',
        'file_download',
    }
)


def job_requires_target(job_type: str, execution_scope: Optional[str] = None) -> bool:
    """Report whether a job needs the launchpoint connected to its target.

    Args:
        job_type: One of the keys in HANDLERS.
        execution_scope: Optional per-job override sent by the server —
            ``'collector'`` forces collector-local execution, ``'target'``
            forces the target connection.  This lets the backend classify a new
            job type without waiting on a collector release; any other value
            (including None) falls back to ``COLLECTOR_LOCAL_JOB_TYPES``.

    Returns:
        bool: True when the job must run with the launchpoint on the target.
    """
    if execution_scope == 'collector':
        return False
    if execution_scope == 'target':
        return True
    return job_type not in COLLECTOR_LOCAL_JOB_TYPES


def run_job(job_type: str, args_json) -> dict:
    """Execute a job and return the result dict.

    Args:
        job_type: One of the keys in HANDLERS.
        args_json: Either a JSON string or an already-parsed dict.

    Returns:
        dict with output_text, exit_code, output_type (and optionally
        output_blob_b64 for file downloads).
    """
    handler = HANDLERS.get(job_type)
    if not handler:
        return {
            'output_text': 'Unknown job_type: %s. Valid types: %s'
            % (job_type, ', '.join(sorted(HANDLERS))),
            'exit_code': -1,
            'output_type': 'text',
        }
    try:
        args = json.loads(args_json) if isinstance(args_json, str) else args_json
    except json.JSONDecodeError as e:
        return {
            'output_text': 'Invalid args JSON: %s' % e,
            'exit_code': -1,
            'output_type': 'text',
        }
    if job_type in ('shell', 'python'):
        with HttpCapture() as capture:
            result = handler(args, capture=capture)
        return capture.attach_result(result)
    return handler(args)
