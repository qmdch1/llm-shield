# 06. 자동 차단

명백한 공격은 자동으로 차단합니다. 다만 막는 대상은 **IP가 아니라 실제 공격 주체**여야 합니다.

## IP 차단이 문제가 되는 경우

1. **요청이 앱 서버를 거쳐 들어오는 경우**: Shield 입장에서는 모든 요청의 IP가 앱 서버 IP입니다. IP를 막으면 서비스 전체가 죽습니다.
2. **NAT, VDI, 프록시 뒤의 사용자**: 한 명 때문에 부서 전체가 막힙니다.
3. **간접 인젝션**: 문서 안에 숨은 공격 문구 때문에 걸린 요청자는 공격자가 아니라 피해자입니다.
4. **자동 차단 역이용**: 공유 문서에 공격 문구를 심어 동료들을 줄줄이 차단시킬 수 있습니다.
5. **IP 위조**: `X-Forwarded-For`를 그대로 믿으면 다른 사람 IP를 차단시킬 수 있습니다.

## 차단 대상 선정

| 상황 | 막을 대상 |
|---|---|
| 사용자가 Shield에 직접 접속 | IP |
| 앱 서버를 거쳐 들어옴 | 최종 사용자 ID (앱이 서명한 헤더로 전달) |
| 앱이 사용자 ID를 안 넘겨줌 | API 키 단위 격리 + 관리자 알림 (IP 자동 차단 안 함) |
| 앱 서버, 모니터링 서버 | IP 차단 금지 목록, 사용자 단위로만 차단 |

앱 서버는 요청에 `X-Shield-User: <사용자ID>`와 HMAC 서명 헤더를 붙입니다. `X-Forwarded-For`는 `trusted_proxies`에 등록된 IP에서 온 경우에만 신뢰합니다.

## 즉시 차단 신호

**즉시 차단해도 되는 것** (프로토콜 레벨, 정상 사용자가 낼 일이 없음)
- HTTP Request Smuggling 시도, 비정상 헤더 조작
- LLM 서버 관리 엔드포인트 스캔 (`/api/pull`, `/api/delete`, `/metrics` 등)
- 알려진 CVE 익스플로잇 페이로드
- 인증 실패 반복
- 채팅 템플릿 특수 토큰 주입
- Unicode Tag 문자 숨김 지시
- H2 Rapid Reset 등 DoS 패턴

**자동 차단하면 안 되는 것** (요청자가 피해자일 수 있음)
- RAG 문서나 툴 결과에서 발견된 인젝션 → 문서 출처를 격리하고 알림만
- Canary 유출 → 응답만 차단, 원인 판단은 사람이
- 확률적 탐지 점수 → 누적 strike로만 반영

## 단계적 차단

| 위반 횟수 | 조치 |
|---|---|
| 1회 | 10분 차단 |
| 2회 (24시간 내) | 1시간 차단 |
| 3회 | 24시간 차단 |
| 4회 이상 | 무기한, 관리자가 수동 해제 |

- 차단할 때마다 `principal.quarantined` 알림을 보내고, 알림에 해제 API 링크를 넣습니다.
- 차단과 해제는 모두 `block_history`에 기록합니다([04. 알림과 히스토리](04-notification-history.md)).
- 반복 공격하는 IP는 nftables ipset에 넣어 커널 단에서 패킷을 버립니다.

## 설정 예시

```yaml
auto_block:
  mode: enforce                  # 처음엔 shadow로 시작 권장
  identity_priority: [signed_user, api_key, ip]
  trusted_proxies: ["10.0.1.5/32"]
  never_block_ip: ["10.0.1.0/24", "10.0.9.10"]
  instant_triggers:
    - http_smuggling
    - admin_endpoint_probe
    - known_exploit
    - special_token_injection
    - unicode_tag_smuggling
    - auth_bruteforce
  no_auto_block_stages: [tool_result, rag_context]
  escalation: [10m, 1h, 24h, manual]
  window: 24h
  kernel_drop: { enabled: true, ipset: "shield_block", after_level: 3 }
```
