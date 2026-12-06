# 키움 국내주식 매매 도우미 — 모의 API 조회/백테스트 데모

## 기능
- 국내주식 종목코드와 종목명 등록
- 키움 REST API 모의투자 환경에서 종목 검색·시세·일봉 조회(키가 설정된 경우)
- 과거 데이터 기반 전략 분석/백테스트와 사용자 검토 기록
- 매수 검토 신호와 사용자 검토 기록
- 등록 종목과 기록을 로컬 data 폴더에 저장

매매 전략, 종목별 한도, 목표/손실 기준은 화면에서 수정하고 `data/trading_settings.json`에 저장할 수 있습니다. 일봉 분석 결과는 `data/analysis_reports.json`에 누적 저장합니다. 최대 보유 종목·총 노출·일일 손실 중단값은 모의 자동주문용 초기 설정이며, 현재 버전에서는 아직 적용되지 않습니다. 현재 신호는 규칙 기반이고 어떤 주문도 전송하지 않습니다.

## 중요
`app.py`는 `https://mockapi.kiwoom.com`을 사용해 키움 API 조회를 수행할 수 있습니다. `KIWOOM_APP_KEY`와 `KIWOOM_SECRET_KEY`가 없으면 조회 기능은 동작하지 않습니다. 실계좌 주문은 지원하지 않으며, 승인 버튼은 사용자 검토 기록만 저장합니다. 별도 V110 파일도 실계좌 조회 전용이고 주문을 전송하지 않습니다. V111 이름의 별도 파일은 이번 검토·수정 대상이 아니며 구형 API·토큰·요청 제한 코드가 남아 있으므로 실행하지 마세요.

## Windows 실행
1. Python 3.11 이상 설치
2. 압축 해제 후 해당 폴더에서 PowerShell 실행
3. `py -m venv .venv`
4. ` .\\.venv\\Scripts\\Activate.ps1`
5. `pip install -r requirements.txt`
6. `streamlit run app.py`

## 다음 단계
키움 REST API 공식 가이드: https://openapi.kiwoom.com/guide/apiguide
공식 시세·계좌 API를 연동하고 모의투자 환경에서 검증한 다음 사용자 승인 후 모의주문을 추가합니다. API 키/시크릿은 채팅이나 소스 코드에 넣지 마세요.



