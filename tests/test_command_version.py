"""Tests for the command dataclass and collector version."""

from pathlib import Path

from reverge_collector import version
from reverge_collector.command import Command

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.9 and 3.10 use pytest's tomli dependency.
    import tomli as tomllib


def test_runtime_version_matches_package_version():
    with (Path(__file__).resolve().parents[1] / 'pyproject.toml').open('rb') as project:
        package_version = tomllib.load(project)['tool']['poetry']['version']
    assert version.__version__ == package_version


def test_command_defaults():
    c = Command(args=['nmap', '-sT'], output_path='/tmp/o.json')
    assert c.args == ['nmap', '-sT']
    assert c.output_path == '/tmp/o.json'
    assert c.sudo is True
    assert c.env is None


def test_command_full_init():
    c = Command(
        args=['x'],
        output_path='/o',
        sudo=False,
        env={'PATH': '/usr/bin'},
    )
    assert c.sudo is False
    assert c.env == {'PATH': '/usr/bin'}


def test_command_equality_by_value():
    a = Command(args=['n'], output_path='/o')
    b = Command(args=['n'], output_path='/o')
    assert a == b
