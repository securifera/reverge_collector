# reverge_collector

<div align="center">

![Python](https://img.shields.io/badge/python-3.9+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)
![Version](https://img.shields.io/badge/version-v1.2.2-orange.svg)

**A comprehensive, distributed security scanning and reconnaissance framework**

[Features](#features) • [Installation](#installation) • [Usage](#usage) • [Architecture](#architecture) • [Tools](#supported-tools) • [API](#api-reference)

</div>

---

## 🎯 Overview

**reverge_collector** is a powerful, distributed security reconnaissance framework designed for red teamers, offensive security engineers, penetration testers, bug bounty hunters, and security researchers. It acts as the collector component for the [reverge](https://www.reverge.io/) attack surface management tool. Built with Python, it provides automated, scalable scanning capabilities across multiple security tools and methodologies.

### Key Highlights

- 🚀 **Distributed Architecture** - Scalable collector-manager design
- 🔧 **Multi-Tool Integration** - Seamless integration with 17 security tools
- 📊 **Intelligent Optimization** - Smart scan ordering and result correlation
- 🌐 **Web-Scale Scanning** - Handle massive target lists efficiently
- 🔒 **Secure Communication** - Encrypted data transmission and API authentication
- 📈 **Real-time Monitoring** - Live scan status and progress tracking

---

## ✨ Features

### 🎛️ **Comprehensive Scanning Capabilities**
- **Network Discovery**: Port scanning with Masscan and Nmap
- **Web Application Testing**: HTTP probing with HTTPX
- **Subdomain Enumeration**: Advanced DNS discovery with Subfinder
- **Vulnerability Assessment**: Template-based scanning with Nuclei
- **Directory Discovery**: Web path enumeration with Feroxbuster
- **Visual Analysis**: Screenshot capture and analysis
- **Certificate Analysis**: SSL/TLS certificate inspection and domain extraction

### 🏗️ **Architecture**
- **Direct Tool Execution**: Lightweight scan orchestration with no external task framework
- **Distributed Processing**: Multi-collector deployment with centralized management
- **Intelligent Scan Ordering**: Tools execute in configurable priority order based on previous results
- **Parallel Execution**: Concurrent scanning via thread pool for maximum performance
- **Process Management**: Advanced process tracking and cancellation capabilities

### 🔐 **Security & Reliability**
- **Encrypted Communication**: AES-256 encryption for all data transmission
- **API Authentication**: Bearer token-based secure API access
- **Session Management**: Robust session handling with key rotation
- **Error Handling**: Comprehensive exception management and recovery
- **Resource Management**: Memory and CPU optimization for large-scale scans

### 📊 **Data Management**
- **Structured Data Models**: Comprehensive object-oriented data representation
- **Relationship Mapping**: Intelligent correlation between scan results
- **Deduplication**: Advanced duplicate detection and removal
- **Historical Tracking**: Scan history and progress monitoring

---

## 🚀 Installation

### Prerequisites

- **Operating System**: Linux (Ubuntu 20.04+ recommended)
- **Python**: 3.9 or higher
- **Memory**: 2GB RAM minimum (4GB+ recommended)
- **Storage**: 10GB available space
- **Network**: Internet connectivity for tool downloads

### Quick Install

```bash
# Clone the repository
git clone https://github.com/securifera/reverge_collector.git
cd reverge_collector

# Run the automated installer
chmod +x install.sh
sudo ./install.sh

# Install Python dependencies
pip install -r requirements.txt

# Or use Poetry for dependency management
poetry install
```

### Manual Installation

<details>
<summary>Click to expand manual installation steps</summary>

```bash
# 1. Install system dependencies
sudo apt update
sudo apt install -y python3 python3-pip git curl wget

# 2. Install security tools
# Masscan
sudo apt install -y masscan

# Nmap
sudo apt install -y nmap

# Install Go (for ProjectDiscovery tools)
wget https://golang.org/dl/go1.21.0.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.21.0.linux-amd64.tar.gz
export PATH=$PATH:/usr/local/go/bin

# Install ProjectDiscovery tools
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Feroxbuster
wget https://github.com/epi052/feroxbuster/releases/latest/download/feroxbuster_amd64.deb
sudo dpkg -i feroxbuster_amd64.deb

# 3. Install Python dependencies
pip install -r requirements.txt

```

</details>

### Docker Installation

[Collector Docker](https://github.com/securifera/collector-docker)

---

## 📖 Usage

### Quick Start

```bash
# Start the scan collector
source venv/bin/activate
python3 reverge_collector/scan_poller.py -x COLLECTOR_API_KEY
```

### Interactive Console

Once running, the interactive console provides real-time control:

```
> h                    # Show help
> d                    # Toggle debug mode
> x                    # Toggle scanner thread
> q                    # Quit application
```

### Import findings without a collector run

`scan_import_cli` serializes scan objects into the `{scan_id, tool_id, obj_list}`
envelope that the Reverge server's `import_scan_data` tool accepts — handy for
recording manual/external findings. It enforces the record dependency graph (a
port needs a host; a component/vuln/endpoint needs a port) and wires parents
automatically.

```bash
# Flag mode — one object graph:
python -m reverge_collector.scan_import_cli --scan-id <hex> \
    --host 1.2.3.4 --port 80 --component Apache --version 1.0 --url https://www.example.com

# Document mode — many objects from a JSON file:
python -m reverge_collector.scan_import_cli --in findings.json --out envelope.json
```

See [docs/import_scan_findings.md](docs/import_scan_findings.md) for the full flag
list, findings-document format, supported record types, and the end-to-end
workflow.

## 🏛️ Architecture

### System Overview

```
┌─────────────────┐    ┌─────────────────┐
│   Reverge       │    │   Collectors    │
│                 │◄──►│                 │
│  - Dashboard    │    │  - Tool Exec    │
│  - Scan Config  │    │  - Data Proc    │
│  - Results View │    │  - Status Report│
└─────────────────┘    └─────────────────┘
         │                                             
         │
         │
┌─────────────────┐
│    Database     │
│                 │
│  - Scan Data    │
│  - Tool Results │
│  - User Config  │
└─────────────────┘
```

### Component Details

#### 🎯 **Scan Collector** (`scan_poller.py`)
- Polls manager for scheduled scans
- Orchestrates tool execution
- Reports scan progress and results
- Handles process management and cleanup

#### 🧠 **Reconnaissance Manager** (`recon_manager.py`)
- Central coordination hub
- API communication with manager via `ApiClient`
- Session and authentication management
- Network interface detection

#### 🔧 **Tool Integration**
Each tool is a `ToolSpec` subclass that declares:
- **Class-level metadata**: name, scan order, collector type, input/output record types
- **`execute_scan()`**: runs the tool and writes output to disk
- **`parse_output()`**: parses tool output into structured `Record` objects

#### 📊 **Data Models** (`data_model.py`)
Comprehensive object-oriented representation:
- `Host`, `Port`, `Domain` - Network assets
- `Certificate`, `WebComponent` - Security artifacts
- `ScanData`, `ToolExecutor` - Scan management
- `CollectionModule` - Modular scan components

---

## 🛠️ Supported Tools

| Tool | Purpose | Integration | Type |
|------|---------|-------------|------|
| **[Masscan](https://github.com/robertdavidgraham/masscan)** | Fast port scanning | Native binary | ✅ Active |
| **[Nmap](https://github.com/nmap/nmap)** | Comprehensive port scanning & service detection | Native binary | ✅ Active |
| **[HTTPX](https://github.com/projectdiscovery/httpx)** | HTTP/HTTPS probing & fingerprinting | Native binary | ✅ Active |
| **[Subfinder](https://github.com/projectdiscovery/subfinder)** | Subdomain enumeration via passive sources | Native binary | ✅ Passive |
| **[Nuclei](https://github.com/projectdiscovery/nuclei)** | Template-based vulnerability scanning | Native binary | ✅ Active |
| **[Feroxbuster](https://github.com/epi052/feroxbuster)** | Fast web directory & content enumeration | Native binary | ✅ Active |
| **[Shodan](https://www.shodan.io/)** | Internet-wide search engine integration | Python API | ✅ Passive |
| **[GAU](https://github.com/lc/gau)** | Fetch known URLs from passive sources | Native binary | ✅ Passive |
| **[SQLMap](https://sqlmap.org/)** | Automated SQL injection detection & exploitation | Native binary | ✅ Active |
| **[NetExec](https://github.com/Pennyw0rth/NetExec)** | Network service enumeration & authentication testing | Native binary | ✅ Active |
| **[Metasploit](https://github.com/rapid7/metasploit-framework)** | Exploitation framework & vulnerability verification | JSON RPC | ✅ Active |
| **[Pyshot](https://github.com/securifera/pyshot)** | Website screenshot capture | PhantomJS | ✅ Active |
| **[Webcap](https://github.com/blacklanternsecurity/webcap)** | Website screenshot capture | Chrome | ✅ Active |
| **[CrapSecrets](https://github.com/irsdl/crapsecrets)** | Cryptographic secret & weak credential detection | Python library | ✅ Active |
| **[IIS Shortname Scanner](https://github.com/lijiejie/IIS_shortname_Scanner)** | IIS short filename enumeration | Python library | ✅ Active |
| **[IP THC DNS](https://hackertarget.com/)** | Reverse IP lookup & subdomain enumeration | Python API | ✅ Passive |
| **[Python](https://www.python.org/)** | Custom Python-based scan modules | Native | ✅ Active |

### Tool Execution Flow

```mermaid
graph LR
    A[Masscan] --> B[Nmap]
    B --> C[HTTPX]
    C --> D[Subfinder]
    D --> E[Nuclei]
    E --> F[Feroxbuster]
    F --> G[Screenshots]
    
    A --> H[Data Import]
    B --> H
    C --> H
    D --> H
    E --> H
    F --> H
    G --> H
```

---

## 📚 API Reference

### Core Classes

#### `ReconManager`
Central management class for scan coordination.

```python
class ReconManager:
    def __init__(self, token: str, manager_url: str)
    def get_scheduled_scans() -> List[ScheduledScan]
    def get_scan_status(scan_id: str) -> ScanStatus
    def import_data(scan_id: str, tool_id: str, results: Dict)
```

#### `ScheduledScan`
Represents a configured scan with tools and targets.

```python
class ScheduledScan:
    def __init__(self, scan_thread: ScheduledScanThread, scan_data: Dict)
    def update_scan_status(status: ScanStatus, error_msg: str = None)
    def register_tool_executor(tool_id: str, executor: ToolExecutor)
    def kill_scan_processes(tool_ids: List[str] = [])
```

#### `ApiClient`
Handles all encrypted HTTP communication with the manager.

```python
class ApiClient:
    def __init__(self, token: str, manager_url: str)
    def get_session_key() -> bytes
    def encrypt_data(data: bytes) -> bytes
    def decrypt_data(data: bytes) -> bytes
```

#### `ToolSpec`
Abstract base class for all integrated security tools.

```python
class ToolSpec(RevergeTool, ABC):
    name: str
    description: str
    scan_order: int
    collector_type: CollectorType
    args: str
    input_records: List[ServerRecordType]
    output_records: List[ServerRecordType]

    def execute_scan(self, scan_input: ScheduledScan) -> None: ...
    def parse_output(self, output_path: str, scan_input: ScheduledScan) -> List[Record]: ...
```

---

## 🔧 Configuration


### Tool Configuration

Tools can be configured with custom arguments:

```python
# Nmap configuration
nmap_tool = Nmap()
nmap_tool.args = "-sV --script +ssl-cert -T4"

# HTTPX configuration  
httpx_tool = Httpx()
httpx_tool.args = "-favicon -td -t 100 -timeout 5"
```

### Process HTTP Capture

The installer builds the Reverge Proxify derivative at
`/usr/local/bin/reverge-proxify`, installs `proxychains4`, and adds the
collector-local interception CA to the system trust store. Shell and Python
collector jobs receive a dedicated loopback proxy and temporary ProxyChains
configuration for their execution lifetime. Captured responses are bounded,
fingerprinted with WappalyzerGo, and submitted to the manager as target-scoped
HTTP observations.

Scheduled scan tools bypass interception by default because they already emit
structured inventory and can use non-HTTP network protocols. A future tool that
needs interception can opt in by setting `ToolSpec.http_capture_enabled = True`.

The production paths can be overridden when packaging a collector with
`REVERGE_PROXIFY_BIN`, `REVERGE_PROXYCHAINS_BIN`,
`REVERGE_PROXIFY_CONFIG_DIR`, and `REVERGE_PROXIFY_CA_CERT`.

ProxyChains covers dynamically linked TCP clients, while the injected proxy
environment covers proxy-aware static clients. Raw sockets, UDP and QUIC,
certificate-pinned clients, and applications with private trust stores are
outside this capture path. ProxyChains works at the TCP connection layer, so
non-HTTP TCP connections made by wrapped tools also enter Proxify's CONNECT
path and can behave differently from a direct connection.

---

## 🧪 Testing

### Running Tests

```bash
# Run all tests
sudo /root/venv/bin/python -m pytest tests/routes/ -q --override-ini="addopts="

# Run specific test modules
pytest tests/routes/test_nmap_scan.py
pytest tests/routes/test_httpx_scan.py
```

### Test Structure

```
tests/
├── conftest.py              # Test configuration
├── routes/                  # Tool-specific tests
│   ├── test_nmap_scan.py
│   ├── test_httpx_scan.py
│   └── test_nuclei_scan.py
```

---

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guidelines](CONTRIBUTING.md) for details.

### Development Setup

```bash
# Fork and clone the repository
git clone https://github.com/your-username/reverge_collector.git
cd reverge_collector

# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install development dependencies
pip install -r requirements.txt

```

### Code Standards

- **Python Style**: Follow PEP 8 guidelines
- **Type Hints**: Use comprehensive type annotations
- **Documentation**: Sphinx-compatible docstrings required
- **Testing**: Maintain >80% test coverage
- **Security**: Follow OWASP secure coding best practices

---

## 📋 Changelog

### v1.2.2 (Current)

- Aligned the package and runtime versions so pip recognizes the update.
- The installer builds from the current checkout even when older wheels are present.

### v1.2.0
- ✅ Removed Luigi task orchestration in favour of direct tool execution
- ✅ Introduced `ToolSpec` abstract base class — all 17 tools migrated
- ✅ Extracted `ApiClient` for clean HTTP/encryption separation
- ✅ Added `RecordStore` for auto-indexed scan data management
- ✅ Added `ProcessHandle` for unified future/PID lifecycle management
- ✅ Renamed package from `waluigi` to `reverge_collector`
- ✅ Scan inputs written to disk per tool for debugging

### v1.0.0
- ✅ Initial release with 17 integrated tools
- ✅ Distributed collector-manager architecture
- ✅ Comprehensive API framework
- ✅ Advanced process management

### Roadmap
- 🔄 Additional tool integrations
- 🔄 Advanced reporting capabilities

---

## 📞 Support

### Documentation
- **Reverge Wiki**: [Reverge Wiki](https://www.reverge.io/)
- **API Docs**: Auto-generated from docstrings

### Community
- **Issues**: [GitHub Issues](https://github.com/securifera/reverge_collector/issues)
- **Discussions**: [GitHub Discussions](https://github.com/securifera/reverge_collector/discussions)

### Commercial Support
For enterprise support and consulting:
- **Website**: [Securifera](https://www.securifera.com/)
- **Email**: contact@securifera.com

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- **ProjectDiscovery** - For excellent security tools (HTTPX, Subfinder, Nuclei)
- **Rapid7** - For Metasploit Framework, the industry-standard penetration testing platform
- **Security Community** - For continuous feedback and contributions

---

<div align="center">

**Built with ❤️ by [Securifera](https://www.securifera.com/)**

</div>
