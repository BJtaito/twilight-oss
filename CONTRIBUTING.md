# Contributing

Twilight Open Source Project는 별도 개발 저장소에서 내보낸 공개판입니다. 이 저장소의 `main`은 내보내기 때마다
통째로 갱신되므로, 받아들인 변경은 개발 저장소에 반영된 뒤 다음 내보내기로 다시 나타납니다.

- 이슈와 Pull Request는 환영합니다. PR이 그대로 병합되지 않고 같은 내용이 다음 내보내기 커밋에 포함될 수 있습니다.
- 제출한 기여는 이 프로젝트의 라이선스(Apache-2.0)로 배포되는 데 동의한 것으로 봅니다
  (Apache-2.0 제5조).
- 다른 프로젝트의 코드를 가져올 때는 MIT·BSD·Apache-2.0처럼 호환되는 라이선스만 쓰고, 출처와 라이선스를
  `THIRD_PARTY_NOTICES.md`에 적어 주세요. GPL·AGPL 코드는 받지 않습니다.
- 테스트: `PYTHONPATH=backend:tests python -m unittest discover -s tests -v`
- 결과·오류·로그에 비밀 값, 원본 ID, 재현용 URL을 남기지 않는다는 원칙과, 대상에 요청을 보내지 않고 사용자가
  직접 실행한 결과를 가져온다는 원칙을 지켜 주세요.

Contributions are welcome under Apache-2.0. This repository is regenerated from a private development
repository, so accepted changes reappear in the next export commit rather than being merged directly.
