import os
import stat
import textwrap
from pathlib import Path

from reverge_collector.http_capture import (
    HttpCapture,
    activate_http_capture,
    get_active_http_capture,
)

_DIGEST = 'a' * 64
_OBSERVATION = {
    'version': 1,
    'requested_url': 'https://example.test/path',
    'effective_url': 'https://example.test/path',
    'effective_host_header': 'example.test',
    'peer_ipv4': '192.0.2.10',
    'status': 200,
    'content_length': 123,
    'method': 'GET',
    'technologies': [
        {
            'product': 'IIS',
            'version': '10.0',
            'cpe': 'cpe:2.3:a:microsoft:internet_information_server:*:*:*:*:*:*:*:*',
        }
    ],
    'technology_detector': {
        'engine': 'wappalyzergo',
        'version': 'v0.2.71',
        'ruleset_sha256': _DIGEST,
    },
}


def _fake_proxify(tmp_path: Path, records=None, *, ready=True) -> str:
    records = (
        records
        if records is not None
        else [
            _OBSERVATION,
            {
                'type': 'summary',
                'version': 1,
                'captured': 1,
                'dropped': 0,
                'deduplicated': 0,
                'truncated': False,
                'reason': 'interrupt',
            },
        ]
    )
    script = tmp_path / ('fake-proxify-%d.py' % len(list(tmp_path.iterdir())))
    source = textwrap.dedent(
        f"""\
        #!/usr/bin/env python3
        import argparse
        import json
        import os
        import signal
        import socket
        import time

        parser = argparse.ArgumentParser()
        parser.add_argument('-http-addr')
        parser.add_argument('-config-directory')
        parser.add_argument('-observations')
        parser.add_argument('-ready-file')
        parser.add_argument('-out-ca')
        args = parser.parse_args()

        if args.out_ca:
            os.makedirs(args.config_directory, mode=0o700, exist_ok=True)
            certificate = 'job-scoped test CA\\n'
            with open(os.path.join(args.config_directory, 'cacert.pem'), 'w') as output:
                output.write(certificate)
            with open(os.path.join(args.config_directory, 'cakey.pem'), 'w') as output:
                output.write('job-scoped test key\\n')
            with open(args.out_ca, 'w') as output:
                output.write(certificate)
            raise SystemExit(0)

        host, port = args.http_addr.rsplit(':', 1)
        listener = socket.socket()
        listener.bind((host, int(port)))
        listener.listen()
        if {ready!r}:
            with open(args.ready_file, 'w', encoding='utf-8') as ready_file:
                json.dump({{
                    'type': 'ready',
                    'http_addr': args.http_addr,
                    'version': 'v-test',
                }}, ready_file)

        records = {records!r}

        def stop(signum, frame):
            with open(args.observations, 'w', encoding='utf-8') as output:
                for record in records:
                    if isinstance(record, str):
                        output.write(record + '\\n')
                    else:
                        output.write(json.dumps(record) + '\\n')
            listener.close()
            raise SystemExit(0)

        signal.signal(signal.SIGINT, stop)
        while True:
            time.sleep(0.05)
        """
    )
    script.write_text(source, encoding='utf-8')
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def _ca_file(tmp_path: Path) -> str:
    path = tmp_path / 'capture-ca.pem'
    path.write_text('test CA', encoding='utf-8')
    return str(path)


def test_default_capture_uses_a_private_job_scoped_ca(tmp_path):
    capture = HttpCapture(
        proxify_path=_fake_proxify(tmp_path),
        proxychains_path='/bin/true',
    )

    with capture:
        assert capture.enabled
        ca_path = Path(capture.environment['SSL_CERT_FILE'])
        ca_directory = ca_path.parent / 'ca'
        key_path = ca_directory / 'cakey.pem'
        assert ca_path.read_text(encoding='utf-8') == 'job-scoped test CA\n'
        assert key_path.read_text(encoding='utf-8') == 'job-scoped test key\n'
        assert stat.S_IMODE(ca_directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(ca_path.stat().st_mode) == 0o644

    assert not ca_path.exists()
    assert not key_path.exists()


def test_ephemeral_ca_requires_all_generated_material(tmp_path):
    script = tmp_path / 'no-ca-material.py'
    script.write_text('#!/usr/bin/env python3\n', encoding='utf-8')
    script.chmod(0o700)
    capture = HttpCapture(
        proxify_path=str(script),
        proxychains_path='/bin/true',
    )

    with capture:
        assert not capture.enabled
        assert capture.proxy_port is None

    summary = capture.attach_result({})['http_capture']
    assert summary['status'] == 'unavailable'
    assert summary['reason'] == 'ca_material_invalid'


def test_capture_builds_isolated_environment_and_attaches_observations(tmp_path):
    proxify = _fake_proxify(tmp_path)
    inherited = {
        'PATH': os.environ.get('PATH', ''),
        'HTTP_PROXY': 'http://old.invalid:8080',
        'https_proxy': 'http://old.invalid:8081',
        'ALL_PROXY': 'socks5://old.invalid:1080',
        'NO_PROXY': 'example.test',
        'SSL_CERT_FILE': '/old/ca.pem',
        'KEEP_ME': 'yes',
    }

    capture = HttpCapture(
        base_environment=inherited,
        proxify_path=proxify,
        proxychains_path='/bin/true',
        config_directory=str(tmp_path / 'config'),
        ca_cert_path=_ca_file(tmp_path),
    )
    with capture:
        assert capture.enabled
        assert get_active_http_capture() is capture
        with activate_http_capture(capture):
            assert get_active_http_capture() is capture
        assert capture.proxy_port is not None
        environment = capture.environment
        proxy_url = 'http://127.0.0.1:%d' % capture.proxy_port
        assert environment['HTTP_PROXY'] == proxy_url
        assert environment['HTTPS_PROXY'] == proxy_url
        assert environment['http_proxy'] == proxy_url
        assert environment['https_proxy'] == proxy_url
        assert environment['KEEP_ME'] == 'yes'
        assert 'ALL_PROXY' not in environment
        assert 'NO_PROXY' not in environment
        assert environment['REQUESTS_CA_BUNDLE'] == str(tmp_path / 'capture-ca.pem')
        assert capture.argv_prefix[:3] == ('/bin/true', '-q', '-f')
        custom_environment = capture.environment_for(
            {'CUSTOM': 'yes', 'NO_PROXY': '*', 'HTTP_PROXY': 'http://wrong.invalid'}
        )
        assert custom_environment['CUSTOM'] == 'yes'
        assert custom_environment['HTTP_PROXY'] == proxy_url
        assert 'NO_PROXY' not in custom_environment
        assert capture.is_proxy_command([proxify])
        assert not capture.is_proxy_command(['/usr/bin/curl', 'https://example.test'])

        config_path = Path(capture.proxychains_config_path)
        config = config_path.read_text(encoding='utf-8')
        exact_local = 'localnet 127.0.0.1:%d/255.255.255.255' % capture.proxy_port
        assert exact_local in config
        assert 'http 127.0.0.1 %d' % capture.proxy_port in config
        assert stat.S_IMODE(config_path.stat().st_mode) == 0o600

    result = capture.attach_result({'output_text': 'done', 'exit_code': 0})
    assert result['http_observations'] == [_OBSERVATION]
    assert result['http_capture'] == {
        'status': 'completed',
        'engine': 'reverge-proxify',
        'version': 'v-test',
        'captured': 1,
        'dropped': 0,
        'deduplicated': 0,
        'truncated': False,
        'reason': 'interrupt',
    }
    assert not config_path.exists()
    assert get_active_http_capture() is None


def test_wrap_argv_places_proxychains_after_sudo(tmp_path):
    capture = HttpCapture(
        proxify_path=_fake_proxify(tmp_path),
        proxychains_path='/bin/true',
        ca_cert_path=_ca_file(tmp_path),
    )
    with capture:
        wrapped = capture.wrap_argv(['sudo', 'nuclei', '-version'])
        assert wrapped[:2] == ['sudo', '/usr/bin/env']
        assert 'HTTP_PROXY=http://127.0.0.1:%d' % capture.proxy_port in wrapped
        assert 'REQUESTS_CA_BUNDLE=%s' % _ca_file(tmp_path) in wrapped
        assert not any(value.startswith('PATH=') for value in wrapped)
        proxychains_index = wrapped.index('/bin/true')
        assert wrapped[proxychains_index : proxychains_index + 3] == [
            '/bin/true',
            '-q',
            '-f',
        ]
        assert wrapped[-2:] == ['nuclei', '-version']


def test_binary_environment_overrides_are_explicit_paths(tmp_path, monkeypatch):
    monkeypatch.setenv('REVERGE_PROXIFY_BIN', _fake_proxify(tmp_path))
    monkeypatch.setenv('REVERGE_PROXYCHAINS_BIN', '/bin/true')
    capture = HttpCapture(ca_cert_path=_ca_file(tmp_path))

    with capture:
        assert capture.enabled
        assert capture.argv_prefix[0] == '/bin/true'


def test_simultaneous_captures_get_distinct_ports_and_files(tmp_path):
    first = HttpCapture(
        proxify_path=_fake_proxify(tmp_path),
        proxychains_path='/bin/true',
        ca_cert_path=_ca_file(tmp_path),
    )
    second = HttpCapture(
        proxify_path=_fake_proxify(tmp_path),
        proxychains_path='/bin/true',
        ca_cert_path=_ca_file(tmp_path),
    )

    with first:
        with second:
            assert first.proxy_port != second.proxy_port
            assert first.proxychains_config_path != second.proxychains_config_path

    assert first.attach_result({})['http_capture']['captured'] == 1
    assert second.attach_result({})['http_capture']['captured'] == 1


def test_missing_binary_disables_capture_without_changing_execution(tmp_path):
    original = {'PATH': '/usr/bin', 'HTTP_PROXY': 'http://existing.invalid:3128'}
    capture = HttpCapture(
        base_environment=original,
        proxify_path=str(tmp_path / 'missing-proxify'),
        proxychains_path='/bin/true',
    )

    with capture:
        assert not capture.enabled
        assert capture.environment == original
        assert capture.argv_prefix == ()

    result = capture.attach_result({'exit_code': 0})
    assert 'http_observations' not in result
    assert result['http_capture']['status'] == 'unavailable'
    assert result['http_capture']['reason'] == 'reverge_proxify_unavailable'


def test_capture_drops_malformed_records_and_keeps_fork_summary(tmp_path):
    invalid = dict(_OBSERVATION, status=999)
    records = [
        'not json',
        invalid,
        {'type': 'http_observation', 'observation': _OBSERVATION},
        {
            'type': 'summary',
            'dropped': 2,
            'deduplicated': 3,
            'truncated': True,
            'reason': 'interrupt',
            'write_error': 'one upstream response could not be written',
        },
    ]
    capture = HttpCapture(
        proxify_path=_fake_proxify(tmp_path, records),
        proxychains_path='/bin/true',
        ca_cert_path=_ca_file(tmp_path),
    )

    with capture:
        pass

    result = capture.attach_result({})
    assert result['http_observations'] == [_OBSERVATION]
    assert result['http_capture']['captured'] == 1
    assert result['http_capture']['dropped'] == 4
    assert result['http_capture']['deduplicated'] == 3
    assert result['http_capture']['truncated'] is True
    assert result['http_capture']['status'] == 'failed'
    assert result['http_capture']['reason'] == 'observation_write_failed'
    assert result['http_capture']['write_error'] == 'one upstream response could not be written'


def test_proxy_that_exits_before_ready_degrades_and_cleans_up(tmp_path):
    script = tmp_path / 'exits.py'
    script.write_text('#!/usr/bin/env python3\n', encoding='utf-8')
    script.chmod(0o700)
    capture = HttpCapture(
        proxify_path=str(script),
        proxychains_path='/bin/true',
        ca_cert_path=_ca_file(tmp_path),
        startup_timeout=0.2,
    )

    with capture:
        assert not capture.enabled
        config_path = capture.proxychains_config_path

    result = capture.attach_result({})
    assert result['http_capture']['reason'] == 'proxy_exited_before_ready'
    if config_path is not None:
        assert not Path(config_path).exists()


def test_missing_ca_disables_capture_before_starting_proxy(tmp_path):
    capture = HttpCapture(
        base_environment={'KEEP_ME': 'yes'},
        proxify_path=_fake_proxify(tmp_path),
        proxychains_path='/bin/true',
        ca_cert_path=str(tmp_path / 'missing-ca.pem'),
    )

    with capture:
        assert not capture.enabled
        assert capture.proxy_port is None
        assert capture.environment == {'KEEP_ME': 'yes'}

    summary = capture.attach_result({})['http_capture']
    assert summary['status'] == 'unavailable'
    assert summary['reason'] == 'ca_certificate_unavailable'
