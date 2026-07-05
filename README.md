# sqli-toolkit

워게임/모의해킹 실습에서 반복적으로 하게 되는 SQL Injection 테스트(Error-based, Blind, Union-based)를 자동화하는 파이썬 도구입니다.

> ⚠️ 반드시 본인이 소유했거나 명시적으로 테스트 허가를 받은 대상에만 사용하세요.

## 지원 기법

| 기법 | 설명 |
| --- | --- |
| Error-based | `updatexml()` 에러 메시지에 실린 서브쿼리 결과를 파싱해서 추출 |
| Blind (Boolean-based) | 참/거짓 응답 차이를 이진탐색으로 비교해서 한 글자씩 추출 |
| Union-based | `ORDER BY`로 컬럼 개수 확인 후, 원하는 컬럼 자리에 값을 끼워 추출 |

## 설치

```bash
pip install requests
```

## 사용법 (모듈로 임포트)

```python
from sqli_toolkit import SQLiTester, dump_tables, dump_columns

tester = SQLiTester(
    target_url="",              # 타겟 URL
    method="POST",
    param="",                   # 인젝션 파라미터명
    prefix="",                  # 실제 존재하는 값 (base) - 타겟에 맞게 설정
    suffix="#",                 # 주석 처리 방식 (# 또는 -- -)
    true_indicator="",          # blind 참 조건 판별 문자열
)

# DB 이름
print(tester.blind_extract("SELECT database()"))

# 테이블/컬럼 목록 전체 덤프
tables = dump_tables(tester)
for t in tables:
    print(t, dump_columns(tester, t))
```

## 사용법 (CLI)

```bash
python3 sqli_toolkit.py "" \
    --method POST --param "" \
    --prefix "" --suffix "#" \
    --true-indicator "" \
    --technique blind --query "SELECT database()"
```

Error-based:
```bash
python3 sqli_toolkit.py "http://target/vuln.php?id=1" \
    --technique error --query "SELECT database()"
```

Union 컬럼 개수 확인:
```bash
python3 sqli_toolkit.py "http://target/vuln.php?id=1" --technique union-columns
```

## 참고

각 타겟마다 쿼리 조립 방식(따옴표 위치, LIKE 와일드카드 `%` 필요 여부 등)이 달라서, `prefix`/`suffix` 값은 Burp로 먼저 수동 확인한 뒤 설정하는 걸 권장합니다.
