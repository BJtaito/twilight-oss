# Source Build 재현성과 의존성 잠금

TWILIGHT `0.1.0a61`은 소스 배포와 빌드 환경을 두 개의 독립된 계약으로 기록한다.

## 의존성 잠금

`SOURCE_BUILD_LOCK.json`은 Python `3.12`, `pyproject.toml`의 직접 의존성 선언과 다음
정확 버전 프로필을 연결한다.

- `requirements/runtime.lock`: 분석 Runtime 직접·전이 의존성
- `requirements/gui.lock`: Runtime, PySide6와 Editable build 도구
- `requirements/windows-build.lock`: GUI, PyInstaller와 Windows packaging 의존성

`lock-check`는 잠금 문서의 Canonical SHA-256, requirements의 `name==version` 항목,
프로젝트 선언과 각 직접 의존성 범위 충족 여부를 검사한다. `--installed`를 추가한 경우
현재 Python 환경의 설치 Distribution 버전도 하나씩 정확히 대조한다.

```powershell
python -m pip install -r requirements/gui.lock
python -m pip install --no-deps --no-build-isolation -e .
python -m twilight source-build lock-check . --profile gui --installed
```

잠금 파일은 버전만 고정한다. PyPI에서 받은 Wheel·sdist의 SHA-256, 게시자 신원,
서명과 신뢰 경로는 기록하거나 검증하지 않으며 선택한 프로필 밖의 추가 설치 Distribution도
거부하지 않는다. 따라서 신뢰할 수 없는 Package Index나 변조된 Cache로부터의 설치를
탐지하거나 완전히 격리된 Python 환경을 증명하는 Supply-chain 계약은 아니다.

## 결정적 소스 ZIP

`source-build archive`는 잠금 문서가 선언한 Source Root와 개별 파일만 수집한다.
Symbolic link·특수 파일·Windows에서 충돌하는 대소문자 경로는 거부하고 파일 수
20,000개, Source 512 MiB, Archive 1 GiB의 상한을 적용한다.

Archive는 다음 형식으로 고정한다.

- Entry 이름의 정렬 순서
- `2020-01-01T00:00:00Z` Entry 시각
- Regular file `0644` 권한
- ZIP Stored, 즉 압축하지 않음
- 파일별 크기·SHA-256과 전체 Source Tree Digest를 담은
  `SOURCE_ARCHIVE_MANIFEST.json`

```powershell
python -m twilight source-build archive . .\build\Twilight-source.zip
python -m twilight source-build verify .\build\Twilight-source.zip --source-root .
```

`verify`는 Archive를 추출하거나 Source를 실행하지 않는다. Entry 경로·중복·정렬·시각·
권한·압축 방식·확장 크기, 내부 Manifest와 Build Lock, 파일별 Hash와 Tree Digest를
검사한다. `--source-root`를 지정하면 현재 Source Tree와도 비교하지만 어떤 파일도
수정하지 않는다.

## CI와 Windows 배포

Linux·Windows CI는 GUI 정확 버전을 설치하고 현재 환경을 잠금과 대조한 뒤, 같은
Checkout에서 Source ZIP을 두 번 생성해 전체 바이트가 같은지 확인한다. Windows packaging은
`windows-build` 프로필 검사 후 `Twilight-source-<version>.zip`과 외부 `.sha256`을
생성한다. `PACKAGE_MANIFEST.json`의 `build_provenance`에는 Source Build Lock Digest,
Dependency Profile과 Dependency Digest가 포함된다.

이 Provenance는 어떤 선언과 정확 버전 집합을 사용했는지 추적하기 위한 것이다. CMake
Toolchain, MSVC, Windows SDK, PyInstaller가 만든 Native DLL·EXE와 제3자 Wheel 자체의
바이트 재현성을 증명하지 않는다. 예상 SHA-256도 신뢰할 수 있는 별도 경로로 얻었을 때만
받은 Archive의 바이트 동일성을 증명한다.
