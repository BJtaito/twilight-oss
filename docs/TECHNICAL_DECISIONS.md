# TWILIGHT 기술 결정

이 문서는 TWILIGHT의 구현 전반에 영향을 주는 기술 결정을 기록한다. 변경이 필요하면 기존 결정을 조용히 덮어쓰지 않고 이유와 영향을 함께 기록한다.

## TD-001 — 자체 구현 언어를 Python과 C로 제한

- 상태: **확정**
- 결정일: 2026-07-19

### 배경

TWILIGHT는 새로운 분석 도구를 빠르게 연결할 수 있어야 하며, 동시에 대용량 파일 처리와 Windows 저수준 기능에서는 충분한 성능을 내야 한다. 한 언어로 모든 기능을 구현하면 개발 속도 또는 성능·저수준 제어 중 하나를 희생하기 쉽다.

### 결정

TWILIGHT가 직접 작성하는 초기 핵심 코드는 다음 두 언어를 사용한다.

- **Python** — 제어·자동화·확장 계층
- **C** — 성능 병목과 운영체제 저수준 계층

Rust와 C++는 초기 TWILIGHT 핵심 코드에 사용하지 않는다. 연결되는 외부 분석 도구가 다른 언어로 작성된 것은 허용하며, TWILIGHT는 해당 도구를 독립 프로세스나 플러그인으로 연동한다.

### Python의 책임

- 분석 Workflow와 작업 Scheduler
- 플러그인 검색, 설치, 업데이트와 버전 관리
- Windows, WSL2, Docker, 격리 VM 작업 실행
- 외부 CLI·GUI 도구 연동
- 결과 Parser와 공통 Evidence 변환
- 작업공간, 설정, SQLite와 캐시
- UI Backend와 실시간 작업 상태
- 규칙 기반 해석과 AI Provider 연동
- 보고서 생성과 사용자 설명
- Plugin SDK

### C의 책임

- 대용량 파일 Memory Mapping과 Streaming 처리
- 한 번의 파일 순회로 가능한 해시·엔트로피·문자열·기본 패턴 분석
- 성능이 필요한 PE/ELF 기본 구조 처리
- 대량 바이트 패턴 검색과 바이너리 비교
- 대용량 덤프·패킷·로그의 병목 처리
- 퍼징 입력 변형과 Crash Signature 계산
- 필요한 Windows Native API와 저수준 기능

이미 검증된 외부 라이브러리나 도구가 있는 기능은 C로 다시 구현하지 않는다. 먼저 연결하고, TWILIGHT 자체 코드에서 실제 병목이 측정된 경우에만 C 모듈로 이동한다.

### Python과 C의 연결

네이티브 코어는 Windows DLL인 `twilight_native.dll`로 빌드하고, 외부에 안정적인 **C ABI**를 제공한다. Python은 CFFI 기반 Wrapper를 통해 DLL을 호출한다.

이 방식을 선택하는 이유는 다음과 같다.

- C 코어가 특정 Python 내부 구조에 종속되지 않는다.
- 네이티브 코어를 독립적으로 테스트할 수 있다.
- Python 버전 변경 시 전체 C 코어를 다시 설계할 필요가 없다.
- 추후 다른 UI나 도구에서도 동일한 C ABI를 재사용할 수 있다.
- 메모리 소유권과 오류 처리를 명시적인 API로 관리할 수 있다.

### ABI 규칙

현재 ABI는 **2**다. ABI 1의 Streaming Scan API를 유지하면서 ABI 2에 Opaque `tw_pe_result`와 Index 기반 Section Getter를 추가했다. Python Wrapper는 DLL ABI가 정확히 일치하지 않으면 로드하지 않고 안전한 Python Fallback으로 전환한다.

- 모든 공개 함수와 구조체에는 ABI 버전을 둔다.
- C에서 할당한 메모리는 반드시 C에서 제공하는 해제 함수로 반환한다.
- 원시 포인터의 수명을 Python에 암묵적으로 맡기지 않는다.
- 오류는 상태 코드와 별도의 오류 메시지 조회 API로 전달한다.
- 큰 파일과 덤프는 불필요하게 Python 메모리로 복사하지 않는다.
- Python이 바이트마다 C 함수를 반복 호출하지 않고 작업을 Batch 단위로 넘긴다.
- C 모듈의 Crash가 핵심 작업공간을 손상시키지 않도록 고위험 작업은 별도 Worker 프로세스에서 실행할 수 있게 한다.

예상되는 최소 공개 형태는 다음과 같다.

```c
typedef enum tw_status {
    TW_OK = 0,
    TW_ERROR_INVALID_ARGUMENT,
    TW_ERROR_IO,
    TW_ERROR_UNSUPPORTED,
    TW_ERROR_INTERNAL
} tw_status;

typedef struct tw_scan_options {
    unsigned int abi_version;
    unsigned int flags;
} tw_scan_options;

typedef struct tw_scan_result tw_scan_result;

tw_status tw_scan_file(
    const char *path_utf8,
    const tw_scan_options *options,
    tw_scan_result **out_result
);

void tw_scan_result_free(tw_scan_result *result);
const char *tw_last_error(void);
```

이 코드는 최종 API가 아니라 메모리 소유권과 오류 전달 원칙을 보여주는 기준이다.

### 성능 원칙

TWILIGHT의 체감 속도는 C 사용 여부만으로 결정되지 않는다. 다음을 함께 적용한다.

- 같은 파일은 가능한 한 한 번만 읽는다.
- 해시 기반으로 이전 결과를 재사용한다.
- 독립적인 분석 플러그인은 자원 한도 안에서 병렬 실행한다.
- 변경된 단계만 다시 실행한다.
- 장시간 작업은 별도 Worker로 보낸다.
- 결과가 완성될 때까지 기다리지 않고 중간 결과를 UI에 전달한다.
- Python 코드를 C로 옮기기 전에 Profiling으로 병목을 확인한다.

### 외부 분석 도구 경계

Ghidra, capa, FLOSS, Nuclei, ZAP, GDB, 퍼저 등은 TWILIGHT 프로세스 내부에 강제로 합치지 않는다.

- CLI 도구는 제한된 Subprocess로 실행한다.
- Linux 도구는 WSL2 또는 Docker Worker에서 실행한다.
- 의심 파일의 실행 분석은 격리 VM Worker에서 실행한다.
- GUI 도구는 설치 경로를 감지하고 작업공간 정보와 함께 실행한다.
- 외부 도구가 실패하거나 Crash해도 TWILIGHT 본체는 계속 동작해야 한다.

### 초기 디렉터리 경계

```text
twilight/
├─ backend/
│  └─ twilight/             # Python 핵심 서비스
├─ native/
│  └─ twilight_native/      # C Native Core
│     ├─ include/
│     ├─ src/
│     └─ CMakeLists.txt
├─ bindings/
│  └─ python/               # CFFI Wrapper
├─ plugins/                 # 외부 도구 Adapter
├─ schemas/                 # Evidence와 Plugin 공통 규격
├─ tests/
└─ docs/
```

### 결과

장점:

- Python으로 플러그인과 자동화 기능을 빠르게 개발할 수 있다.
- 실제 병목만 C로 최적화할 수 있다.
- 네이티브 코어와 Python 계층을 독립적으로 테스트할 수 있다.
- Windows 저수준 기능을 직접 제어할 수 있다.
- 지원 언어가 두 개로 제한되어 학습과 유지보수 부담이 명확하다.

비용:

- DLL과 Python Wrapper의 빌드·배포가 필요하다.
- ABI, 문자열 인코딩, 메모리 소유권 규칙을 엄격히 관리해야 한다.
- C 코드는 메모리 안전성 검사를 위해 Sanitizer, 정적 분석과 충분한 테스트가 필요하다.
- Python과 C 양쪽에 동일 기능이 중복되지 않도록 책임 경계를 지켜야 한다.
