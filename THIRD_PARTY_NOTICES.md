# Third-party notices

Twilight itself is licensed under the Apache License, Version 2.0 (see `LICENSE`
and `NOTICE`). This file records the third-party code, data, libraries and tools
Twilight uses and how each is used. License texts are in `requirements/licenses/`.
See the upstream attribution lists below for further notices about components
built into third-party binaries.

Sections:

1. Code and data included in Twilight's source
2. Python libraries distributed with Twilight
3. Build and test tools (not part of Twilight's own code)
4. External tools Twilight connects to or reads results from (not distributed)

---

# 1. Code and data included in Twilight's source

## PE import hash (imphash) rules and ordinal-name tables

`backend/twilight/pe_imports.py` (the `compute_imphash` function) and
`backend/twilight/_pefile_ordinal_names.py` port the pefile-compatible import
hash rules and ordinal-to-name tables from:

- **morluto/rea** — https://github.com/morluto/rea — MIT License, Copyright (c)
  2026 morluto. The import-hash token rule and the ordinal-name tables were
  ported from this project's `src/native/pe/` implementation.
- **pefile** — https://github.com/erocarrera/pefile — MIT License, Copyright (c)
  2004-2024 Ero Carrera. The ordinal-name tables are pefile's own data (consulted
  by `ordlookup.ords`), tracked at pefile 2024.8.26.

### MIT License

```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## AFL++ dictionaries

- Source: https://github.com/AFLplusplus/AFLplusplus/tree/v4.40c/dictionaries
  (commit e5a8ba39ecf97d05e286fdd4e01da96554dbf64f)
- Upstream license: [Apache-2.0](https://github.com/AFLplusplus/AFLplusplus/blob/v4.40c/LICENSE)
- `backend/twilight/_afl_dictionaries.py` bundles 28 of these format dictionaries unmodified. Per
  the AFL++ README, they were written by Michal Zalewski and AFL++ contributors and imported from
  oss-fuzz, go-fuzz and libFuzzer.

## SecLists example table

- Source: https://github.com/danielmiessler/SecLists (pinned commit
  64e7d0b910015fa4e8dffa9fed7aba7d73e4673d)
- License: MIT, Copyright (c) 2018 Daniel Miessler; see
  [requirements/licenses/seclists.txt](requirements/licenses/seclists.txt).
- `backend/twilight/document_input_tests.py` uses table-related names from the
  pinned file as a built-in document input example.

---

# 2. Python libraries distributed with Twilight

These are installed from the pinned versions in `requirements/*.lock` and are
included in the Windows portable package. Twilight does not modify them.

| Library | Version | License | License text | Use |
|---|---|---|---|---|
| [Capstone](https://github.com/capstone-engine/capstone) | 5.0.9 | BSD-3-Clause; LLVM portions under the University of Illinois/NCSA Open Source License | [capstone.txt](requirements/licenses/capstone.txt), [capstone-llvm.txt](requirements/licenses/capstone-llvm.txt) | Disassembly |
| [LIEF](https://github.com/lief-project/LIEF/tree/1.0.0) | 1.0.0 | Apache-2.0 | [lief.txt](requirements/licenses/lief.txt) | ELF and Mach-O structure, loaded on demand in a separate process |
| [pefile](https://github.com/erocarrera/pefile) | 2023.2.7 | MIT | [pefile.txt](requirements/licenses/pefile.txt) | PE parsing |
| [YARA-X](https://github.com/VirusTotal/yara-x) | 1.24.0 | BSD-3-Clause | [yara-x.txt](requirements/licenses/yara-x.txt) | YARA rule checks |
| [Z3](https://github.com/Z3Prover/z3) (z3-solver) | 4.13.4.0 | MIT | [z3-solver.txt](requirements/licenses/z3-solver.txt) | CTF constraint solving |
| [PyYAML](https://github.com/yaml/pyyaml) | 6.0.2 | MIT | [pyyaml.txt](requirements/licenses/pyyaml.txt) | Configuration and rule files |
| [simplejson](https://github.com/simplejson/simplejson) | 4.3.0 | MIT or AFL-2.1 | [simplejson.txt](requirements/licenses/simplejson.txt) | JSON input tests |
| [cffi](https://github.com/python-cffi/cffi) | 1.17.1 | MIT | [cffi.txt](requirements/licenses/cffi.txt) | Native PE parser binding |
| [pycparser](https://github.com/eliben/pycparser) | 2.22 | BSD-3-Clause | [pycparser.txt](requirements/licenses/pycparser.txt) | Dependency of cffi |
| [PySide6, shiboken6](https://code.qt.io/cgit/pyside/pyside-setup.git/) (Qt for Python) | 6.11.1 | LGPL-3.0-only | [pyside6-lgpl-3.0.txt](requirements/licenses/pyside6-lgpl-3.0.txt), [pyside6-gpl-3.0.txt](requirements/licenses/pyside6-gpl-3.0.txt) | GUI |

## Qt for Python (PySide6) under the LGPL

PySide6, shiboken6 and the Qt libraries they bring are used unmodified under
the GNU Lesser General Public License version 3 (the LGPL incorporates the GNU
GPL version 3, so both texts are included). In the Windows portable package
they are shipped as separate shared libraries and Python modules inside the
`Twilight` folder, so a user can replace them with another compatible build.
Sources: [Qt for Python 6.11.1](https://code.qt.io/cgit/pyside/pyside-setup.git/tree/?h=v6.11.1),
[Qt 6.11.1 modules](https://download.qt.io/official_releases/qt/6.11/6.11.1/submodules/),
and [Qt WebEngine 6.11.1](https://github.com/qt/qtwebengine/tree/v6.11.1).

Qt WebEngine contains Chromium. Qt WebEngine 6.11.1 pins the
[Chromium source used by Qt](https://github.com/qt/qtwebengine-chromium/tree/58c11ad487f8a237cf0ac71cc3e818b52db150df).
See [Chromium's license](requirements/licenses/qtwebengine-chromium.txt),
the [LGPL 2.1 text shipped with that Chromium source](requirements/licenses/qtwebengine-lgpl-2.1.txt),
[Qt WebEngine's component attributions](https://doc.qt.io/qt-6.11/qtwebengine-licensing.html)
and [Qt's other third-party notices](https://doc.qt.io/qt-6.11/licenses-used-in-qt.html).

## CPython runtime

The Windows portable package contains CPython 3.12, under the Python Software
Foundation license and the historical licenses listed by CPython. The build
copies `LICENSE.txt` from the same Python installation it packages into
`requirements/licenses/cpython.txt` in the Windows ZIP, including any
third-party notices supplied by that installation. See also
[Python 3.12 history and licenses](https://docs.python.org/3.12/license.html).

---

# 3. Build and test tools

These are used to build or test Twilight. Their code is not part of Twilight's
source.

| Tool | Version | License | Notes |
|---|---|---|---|
| [PyInstaller](https://github.com/pyinstaller/pyinstaller) | 6.11.1 | GPL-2.0-or-later with the Bootloader Exception | Builds the Windows executables. The bootloader exception permits distributing the bundled executables under any license. Text: [pyinstaller.txt](requirements/licenses/pyinstaller.txt) |
| pyinstaller-hooks-contrib | 2025.1 | GPL-2.0-or-later or Apache-2.0 (runtime hooks Apache-2.0) | Build-time hooks |
| altgraph | 0.17.4 | MIT | PyInstaller dependency |
| packaging | 24.2 | Apache-2.0 or BSD-2-Clause | Build dependency |
| pywin32-ctypes | 0.2.3 | BSD-3-Clause | PyInstaller dependency on Windows |
| setuptools, wheel | 75.8.0, 0.45.1 | MIT | Python packaging |
| [Hypothesis](https://github.com/HypothesisWorks/hypothesis) | 6.170.17 | MPL-2.0 | Property-based input tests only |
| sortedcontainers | 2.4.0 | Apache-2.0 | Hypothesis dependency |
| CMake, a C compiler | - | various | Build the native PE parser (`native/`) |

---

# 4. External tools Twilight connects to or reads results from

Twilight does not include these tools. The user installs and runs them, or
connects an existing installation; Twilight starts the connected executable or
reads a result file the user saved. Their licenses apply to the tools
themselves, not to Twilight.

| Tool | License | How Twilight uses it |
|---|---|---|
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Apache-2.0 | Headless decompilation of a user-connected installation |
| [Detect It Easy](https://github.com/horsicq/DIE-engine/tree/4.0.0) 4.0.0 | MIT | Runs the user-connected `diec` executable for static identification; its signature databases and libraries are not bundled |
| [capa](https://github.com/mandiant/capa), [FLOSS](https://github.com/mandiant/flare-floss) | Apache-2.0 | Plugin manifests for user-installed executables |
| [CASR](https://github.com/ispras/casr/tree/v2.13.1) v2.13.1 | Apache-2.0 | Reads an existing CASR JSON report |
| [WinAFL](https://github.com/googleprojectzero/winafl), [DynamoRIO](https://github.com/DynamoRIO/dynamorio) | Apache-2.0, BSD-3-Clause | Generates fuzzing command plans; does not run them |
| [Jackalope](https://github.com/googleprojectzero/Jackalope) | Apache-2.0 | Generates fuzzing command plans; does not run them |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Reads a user-saved JSON report |
| [oasdiff](https://github.com/oasdiff/oasdiff) | Apache-2.0 | Reads a user-saved result |
| [subfinder](https://github.com/projectdiscovery/subfinder), [httpx](https://github.com/projectdiscovery/httpx), [naabu](https://github.com/projectdiscovery/naabu) | MIT | Converts user-saved output into de-identified labels |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | MIT | Plugin manifest for a user-installed executable |
| [Suricata](https://suricata.io/) | GPL-2.0-only | Plugin manifest for a user-installed executable |
| [TShark](https://www.wireshark.org/) (Wireshark) | GPL-2.0-or-later | Plugin manifest for a user-installed executable |
| [Zeek](https://zeek.org/) | BSD-3-Clause | Plugin manifest for a user-installed executable |
| Ollama, llama.cpp and other OpenAI-compatible local model servers | various | Optional local model endpoint for CTF assistance |

The application icon (`assets/twilight-icon.png`) was generated for this
project; see `assets/README.md`.
