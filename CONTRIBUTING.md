# Contributing Guide

간단하고 재현 가능한 변경을 선호합니다. 큰 리팩터링보다 규칙 품질 개선 중심 PR을 권장합니다.

## 1) 규칙 추가/수정
- YARA: `yara/` 또는 `cve-*/yara/`에 `.yar` 추가
- Sigma: `sigma/` 또는 `cve-*/sigma/`에 `.yml` 추가
- 파일명과 규칙명(rule title/id/stem)은 일관되게 유지

## 2) Sigma 태그 규칙
- 태그는 반드시 네임스페이스 형식 사용: `namespace.name`
- 예: `attack.execution`, `custom.mcp`, `cve.2025.6514`

## 3) 로컬 검증
저장소 루트에서 아래 명령을 실행하세요.

```sh
python tests/validate_rules.py
```

## 4) PR 체크리스트
- [ ] 규칙 목적/탐지 근거가 설명되어 있음
- [ ] positive fixture와 benign fixture 의도가 분명함
- [ ] `python tests/validate_rules.py` 통과
- [ ] 문서(`README.md`, `siem-queries/`) 필요 시 함께 업데이트
- [ ] 시크릿/토큰/개인정보 미포함
