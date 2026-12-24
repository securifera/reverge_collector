"""Tests for the ToolSpec abstract base class in reverge_collector.tool_spec.

ToolSpec consolidates the boilerplate for tool implementations (idempotency,
input persistence, error wrapping). We test the concrete helpers + the
abstract interface contract via a minimal concrete subclass.
"""

import os
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from reverge_collector import data_model
from reverge_collector.tool_spec import ToolSpec

# ---------------------------------------------------------------------------
# A minimal concrete tool for exercising the base class helpers
# ---------------------------------------------------------------------------


class _StubTool(ToolSpec):
    """Concrete ToolSpec that records execute_scan/parse_output calls."""

    name = 'stub'
    description = 'test stub'
    scan_order = 1

    def __init__(self):
        super().__init__()
        self.execute_calls = []
        self.parse_calls = []
        self.fake_records = []

    def execute_scan(self, scan_input):
        self.execute_calls.append(scan_input)

    def parse_output(self, output_path, scan_input):
        self.parse_calls.append((output_path, scan_input))
        return self.fake_records


class _StreamingTool(ToolSpec):
    """Concrete ToolSpec exercising the streaming/batched import path."""

    name = 'streamer'
    streaming_import = True
    delete_output_after_import = True

    def __init__(self, batches):
        super().__init__()
        self._batches = batches
        self.batch_calls = []

    def execute_scan(self, scan_input):
        pass

    def parse_output(self, output_path, scan_input):
        return []

    def iter_parsed_batches(self, output_path, scan_input):
        yield from self._batches


class _BrokenTool(ToolSpec):
    """Concrete ToolSpec that raises in execute_scan — for error paths."""

    name = 'broken'

    def execute_scan(self, scan_input):
        raise RuntimeError('intentional execute failure')

    def parse_output(self, output_path, scan_input):
        return []


# ---------------------------------------------------------------------------
# __init__ sets the four callable attrs to expected defaults
# ---------------------------------------------------------------------------


def test_tool_spec_init_binds_scan_func_to_run_scan():
    t = _StubTool()
    assert t.scan_func == t._run_scan


def test_tool_spec_init_binds_import_func_to_run_import():
    t = _StubTool()
    assert t.import_func == t._run_import


def test_tool_spec_init_default_modules_func_returns_empty_list():
    t = _StubTool()
    assert t.modules_func() == []


def test_tool_spec_init_default_scope_func_returns_false():
    t = _StubTool()
    assert t.scope_func() is False


# ---------------------------------------------------------------------------
# ToolSpec is abstract — can't instantiate without overriding the two methods
# ---------------------------------------------------------------------------


def test_tool_spec_cannot_be_instantiated_directly():
    with pytest.raises(TypeError):
        ToolSpec()


def test_subclass_missing_parse_output_cannot_instantiate():
    class _PartialTool(ToolSpec):
        name = 'partial'

        def execute_scan(self, scan_input):
            pass

        # parse_output deliberately missing

    with pytest.raises(TypeError):
        _PartialTool()


# ---------------------------------------------------------------------------
# get_output_path — default naming pattern
# ---------------------------------------------------------------------------


def test_get_output_path_default_pattern(monkeypatch, tmp_path):
    """Default path is <init_tool_folder>/<tool>_outputs_<scan_id>."""
    t = _StubTool()
    scan_input = SimpleNamespace(id='scan-abc', current_tool=SimpleNamespace(name='stub'))

    def fake_init_folder(tool_name, kind, scan_id):
        return str(tmp_path / tool_name / kind / scan_id)

    with patch('reverge_collector.tool_spec.scan_utils.init_tool_folder', fake_init_folder):
        path = t.get_output_path(scan_input)

    assert path.endswith(f'stub{os.sep}outputs{os.sep}scan-abc{os.sep}stub_outputs_scan-abc')


# ---------------------------------------------------------------------------
# _run_scan — happy path + error path
# ---------------------------------------------------------------------------


def test_run_scan_calls_execute_scan_and_returns_true(tmp_path):
    t = _StubTool()
    scan_input = SimpleNamespace(
        id='s1',
        current_tool=SimpleNamespace(name='stub'),
        scan_data=SimpleNamespace(
            get_hosts=lambda: [],
            get_domains=lambda: [],
            host_port_obj_map={},
            get_port_number_list_from_scope=lambda: [],
            subnet_map={},
        ),
    )

    def fake_init_folder(tool_name, kind, scan_id):
        return str(tmp_path)

    with patch('reverge_collector.tool_spec.scan_utils.init_tool_folder', fake_init_folder):
        result = t._run_scan(scan_input)

    assert result is True
    assert t.execute_calls == [scan_input]


def test_run_scan_propagates_execute_scan_exception(tmp_path):
    """A failing execute_scan re-raises but logs first."""
    t = _BrokenTool()
    scan_input = SimpleNamespace(
        id='s1',
        current_tool=SimpleNamespace(name='broken'),
        scan_data=SimpleNamespace(
            get_hosts=lambda: [],
            get_domains=lambda: [],
            host_port_obj_map={},
            get_port_number_list_from_scope=lambda: [],
            subnet_map={},
        ),
    )

    def fake_init_folder(tool_name, kind, scan_id):
        return str(tmp_path)

    with patch('reverge_collector.tool_spec.scan_utils.init_tool_folder', fake_init_folder):
        with pytest.raises(RuntimeError, match='intentional execute failure'):
            t._run_scan(scan_input)


class _FakeCapture:
    def __init__(self, events, *, enter_error=None):
        self.events = events
        self.enter_error = enter_error

    def __enter__(self):
        self.events.append('capture_enter')
        if self.enter_error is not None:
            raise self.enter_error
        return self

    def close(self):
        self.events.append('capture_close')

    def attach_result(self, result):
        self.events.append('capture_result')
        result['http_capture'] = {'status': 'completed', 'captured': 1}
        result['http_observations'] = [{'version': 1, 'status': 200}]
        return result


class _FakeActivation:
    def __init__(self, events):
        self.events = events

    def __enter__(self):
        self.events.append('activate_enter')

    def __exit__(self, exc_type, exc_value, traceback):
        self.events.append('activate_exit')


def _capture_scan_input(manager):
    return SimpleNamespace(
        id='schedule-1',
        scan_id='scan-1',
        target_id='target-1',
        scan_thread=SimpleNamespace(recon_manager=manager),
        current_tool=SimpleNamespace(name='stub'),
    )


def test_run_scan_captures_then_submits_after_close():
    events = []
    manager = MagicMock()
    manager.submit_http_capture.side_effect = lambda *args: events.append('submit')
    capture = _FakeCapture(events)
    tool = _StubTool()
    tool.http_capture_enabled = True
    tool.execute_scan = lambda scan: events.append('execute')
    scan_input = _capture_scan_input(manager)

    with (
        patch.object(tool, '_write_scan_inputs'),
        patch('reverge_collector.tool_spec.http_capture.HttpCapture', return_value=capture),
        patch(
            'reverge_collector.tool_spec.http_capture.activate_http_capture',
            return_value=_FakeActivation(events),
        ),
        patch(
            'reverge_collector.tool_spec.uuid.uuid4',
            return_value=SimpleNamespace(hex='c' * 32),
        ),
    ):
        assert tool._run_scan(scan_input) is True

    assert events == [
        'capture_enter',
        'activate_enter',
        'execute',
        'activate_exit',
        'capture_close',
        'capture_result',
        'submit',
    ]
    manager.submit_http_capture.assert_called_once_with(
        'c' * 32,
        'target-1',
        'scan-1',
        {'status': 'completed', 'captured': 1},
        [{'version': 1, 'status': 200}],
    )


def test_run_scan_submits_capture_without_masking_scanner_exception():
    events = []
    manager = MagicMock()
    manager.submit_http_capture.side_effect = lambda *args: events.append('submit')
    capture = _FakeCapture(events)
    tool = _StubTool()
    tool.http_capture_enabled = True

    def fail_scan(scan):
        events.append('execute')
        raise RuntimeError('scanner failed')

    tool.execute_scan = fail_scan
    scan_input = _capture_scan_input(manager)
    with (
        patch.object(tool, '_write_scan_inputs'),
        patch('reverge_collector.tool_spec.http_capture.HttpCapture', return_value=capture),
        patch(
            'reverge_collector.tool_spec.http_capture.activate_http_capture',
            return_value=_FakeActivation(events),
        ),
    ):
        with pytest.raises(RuntimeError, match='scanner failed'):
            tool._run_scan(scan_input)

    assert events[-4:] == ['activate_exit', 'capture_close', 'capture_result', 'submit']


def test_run_scan_ignores_capture_startup_and_upload_failures():
    events = []
    manager = MagicMock()
    manager.submit_http_capture.side_effect = RuntimeError('manager unavailable')
    capture = _FakeCapture(events, enter_error=OSError('proxy unavailable'))
    tool = _StubTool()
    tool.http_capture_enabled = True
    tool.execute_scan = lambda scan: events.append('execute')
    scan_input = _capture_scan_input(manager)
    with (
        patch.object(tool, '_write_scan_inputs'),
        patch('reverge_collector.tool_spec.http_capture.HttpCapture', return_value=capture),
        patch('reverge_collector.tool_spec.http_capture.activate_http_capture') as activate,
    ):
        assert tool._run_scan(scan_input) is True

    activate.assert_not_called()
    assert events == ['capture_enter', 'execute', 'capture_close', 'capture_result']
    manager.submit_http_capture.assert_called_once()


def test_run_scan_does_not_start_capture_without_explicit_opt_in():
    manager = MagicMock()
    tool = _StubTool()
    scan_input = _capture_scan_input(manager)
    with (
        patch.object(tool, '_write_scan_inputs'),
        patch('reverge_collector.tool_spec.http_capture.HttpCapture') as capture_class,
    ):
        assert tool._run_scan(scan_input) is True

    assert tool.execute_calls == [scan_input]
    capture_class.assert_not_called()
    manager.submit_http_capture.assert_not_called()


# ---------------------------------------------------------------------------
# _run_import — exists-check / already-done / pre-import retry paths
# ---------------------------------------------------------------------------


def test_run_import_returns_true_when_output_missing(tmp_path):
    """No output file on disk → import is a no-op success."""
    t = _StubTool()
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='stub'))
    nonexistent = str(tmp_path / 'never-written')
    with patch.object(t, 'get_output_path', return_value=nonexistent):
        result = t._run_import(scan_input)
    assert result is True
    assert t.parse_calls == []


def test_run_import_calls_parse_output_when_output_exists(tmp_path):
    """Output file exists, no already-done flag, no pre-import cache → parse."""
    t = _StubTool()
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='stub'))
    output_path = tmp_path / 'output.json'
    output_path.write_text('{}')
    with (
        patch.object(t, 'get_output_path', return_value=str(output_path)),
        patch('reverge_collector.tool_spec._import_already_done', return_value=False),
        patch('reverge_collector.tool_spec._load_pre_import_arr', return_value=None),
        patch('reverge_collector.tool_spec._import_results') as mock_import,
    ):
        result = t._run_import(scan_input)
    assert result is True
    assert len(t.parse_calls) == 1
    mock_import.assert_called_once()


def test_run_import_skips_parse_when_already_done(tmp_path):
    """import_already_done returns True → short-circuit, parse never called."""
    t = _StubTool()
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='stub'))
    output_path = tmp_path / 'output.json'
    output_path.write_text('{}')
    with (
        patch.object(t, 'get_output_path', return_value=str(output_path)),
        patch('reverge_collector.tool_spec._import_already_done', return_value=True),
    ):
        result = t._run_import(scan_input)
    assert result is True
    assert t.parse_calls == []


def test_run_import_retries_from_pre_import_cache_even_when_output_deleted(tmp_path):
    """Gate reorder: a deleted raw output must NOT hide a pending pre-import.

    With the raw output removed (e.g. a streaming/delete tool that crashed
    mid-POST) but ``tool_pre_import_json`` present, the retry path must still
    fire instead of short-circuiting on the missing output file.
    """
    t = _StubTool()
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='stub'))
    nonexistent = str(tmp_path / 'deleted-output.json')
    cached_records = [{'id': 'r1'}]
    with (
        patch.object(t, 'get_output_path', return_value=nonexistent),
        patch('reverge_collector.tool_spec._import_already_done', return_value=False),
        patch(
            'reverge_collector.tool_spec._load_pre_import_arr',
            return_value=cached_records,
        ),
        patch('reverge_collector.tool_spec._post_pre_import') as mock_post,
    ):
        result = t._run_import(scan_input)
    assert result is True
    mock_post.assert_called_once_with(scan_input, cached_records, nonexistent)


def test_run_import_already_done_checked_before_output_existence(tmp_path):
    """Gate reorder: a completion marker wins even if the raw output is gone."""
    t = _StubTool()
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='stub'))
    nonexistent = str(tmp_path / 'deleted-output.json')
    with (
        patch.object(t, 'get_output_path', return_value=nonexistent),
        patch('reverge_collector.tool_spec._import_already_done', return_value=True) as done,
        patch('reverge_collector.tool_spec._load_pre_import_arr') as load,
    ):
        result = t._run_import(scan_input)
    assert result is True
    done.assert_called_once()
    load.assert_not_called()
    assert t.parse_calls == []


def test_run_import_streaming_imports_each_batch_and_finishes(tmp_path):
    """streaming_import → import each batch, write completion marker, delete output."""
    batch_a = [SimpleNamespace(id='a')]
    batch_b = [SimpleNamespace(id='b')]
    t = _StreamingTool([batch_a, batch_b])
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='streamer'))
    output_path = tmp_path / 'screenshots.json'
    output_path.write_text('lines')
    with (
        patch.object(t, 'get_output_path', return_value=str(output_path)),
        patch('reverge_collector.tool_spec._import_already_done', return_value=False),
        patch('reverge_collector.tool_spec._load_pre_import_arr', return_value=None),
        patch('reverge_collector.tool_spec._import_batch') as mock_batch,
        patch('reverge_collector.tool_spec._write_import_complete_marker') as mock_marker,
    ):
        result = t._run_import(scan_input)
    assert result is True
    assert [c.args for c in mock_batch.call_args_list] == [
        (scan_input, batch_a),
        (scan_input, batch_b),
    ]
    mock_marker.assert_called_once_with(str(output_path))
    # delete_output_after_import → raw output removed once import completes
    assert not output_path.exists()


def test_run_import_streaming_prefers_raw_output_over_pre_import_cache(tmp_path):
    """Regression: a streaming tool must stream from the raw output even when a
    (potentially huge) tool_pre_import_json exists.

    Loading that whole-file cache and POSTing it in one shot is exactly the
    unbounded-memory crash the streaming path exists to avoid, so the pre-import
    retry helpers must not be consulted while the raw output is present.
    """
    batch_a = [SimpleNamespace(id='a')]
    t = _StreamingTool([batch_a])
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='streamer'))
    output_path = tmp_path / 'screenshots.json'
    output_path.write_text('lines')
    with (
        patch.object(t, 'get_output_path', return_value=str(output_path)),
        patch('reverge_collector.tool_spec._import_already_done', return_value=False),
        patch('reverge_collector.tool_spec._load_pre_import_arr') as load,
        patch('reverge_collector.tool_spec._post_pre_import') as post,
        patch('reverge_collector.tool_spec._import_batch') as mock_batch,
        patch('reverge_collector.tool_spec._write_import_complete_marker') as mock_marker,
    ):
        result = t._run_import(scan_input)
    assert result is True
    mock_batch.assert_called_once_with(scan_input, batch_a)
    load.assert_not_called()
    post.assert_not_called()
    mock_marker.assert_called_once_with(str(output_path))


def test_run_import_streaming_reclaims_stale_pre_import_and_raw_output(tmp_path):
    """On streaming completion, both large on-disk files are removed."""
    t = _StreamingTool([[SimpleNamespace(id='a')]])
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='streamer'))
    output_path = tmp_path / 'screenshots.json'
    output_path.write_text('lines')
    stale_pre = tmp_path / 'tool_pre_import_json'
    stale_pre.write_text('["huge-stale-blob"]')
    with (
        patch.object(t, 'get_output_path', return_value=str(output_path)),
        patch('reverge_collector.tool_spec._import_already_done', return_value=False),
        patch('reverge_collector.tool_spec._import_batch'),
    ):
        result = t._run_import(scan_input)
    assert result is True
    # Completion marker written; both giant files reclaimed.
    assert (tmp_path / 'tool_import_json').exists()
    assert not output_path.exists()
    assert not stale_pre.exists()


def test_run_import_streaming_falls_back_to_pre_import_when_output_gone(tmp_path):
    """If the raw output is gone (already reclaimed) but a pre-import cache
    remains and completion isn't marked, fall back to the cached re-POST."""
    t = _StreamingTool([])
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='streamer'))
    nonexistent = str(tmp_path / 'gone.json')
    cached = [{'id': 'r1'}]
    with (
        patch.object(t, 'get_output_path', return_value=nonexistent),
        patch('reverge_collector.tool_spec._import_already_done', return_value=False),
        patch('reverge_collector.tool_spec._load_pre_import_arr', return_value=cached),
        patch('reverge_collector.tool_spec._post_pre_import') as post,
    ):
        result = t._run_import(scan_input)
    assert result is True
    post.assert_called_once_with(scan_input, cached, nonexistent)


def test_run_import_deletes_output_on_non_streaming_path_when_flagged(tmp_path):
    """delete_output_after_import also applies to the standard parse path."""

    class _DeletingTool(_StubTool):
        delete_output_after_import = True

    t = _DeletingTool()
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='stub'))
    output_path = tmp_path / 'output.json'
    output_path.write_text('{}')
    with (
        patch.object(t, 'get_output_path', return_value=str(output_path)),
        patch('reverge_collector.tool_spec._import_already_done', return_value=False),
        patch('reverge_collector.tool_spec._load_pre_import_arr', return_value=None),
        patch('reverge_collector.tool_spec._import_results'),
    ):
        result = t._run_import(scan_input)
    assert result is True
    assert not output_path.exists()


def test_run_import_uses_pre_import_cache_when_present(tmp_path):
    """Pre-import cache exists → re-POST without re-parsing."""
    t = _StubTool()
    scan_input = SimpleNamespace(id='s1', current_tool=SimpleNamespace(name='stub'))
    output_path = tmp_path / 'output.json'
    output_path.write_text('{}')
    cached_records = [{'id': 'r1'}, {'id': 'r2'}]
    with (
        patch.object(t, 'get_output_path', return_value=str(output_path)),
        patch('reverge_collector.tool_spec._import_already_done', return_value=False),
        patch(
            'reverge_collector.tool_spec._load_pre_import_arr',
            return_value=cached_records,
        ),
        patch('reverge_collector.tool_spec._post_pre_import') as mock_post,
    ):
        result = t._run_import(scan_input)
    assert result is True
    # Cached path bypasses parse_output entirely.
    assert t.parse_calls == []
    mock_post.assert_called_once_with(scan_input, cached_records, str(output_path))
