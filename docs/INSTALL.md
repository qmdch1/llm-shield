# 설치 가이드

LLM Shield(`shield`)를 온프레미스 LLM 서버 앞에 설치하는 방법입니다. AI 코딩 에이전트에게 맡기려면 [AGENTS.md](../AGENTS.md)를 참고하세요.

구성: 클라이언트 -> **Shield (8443)** -> LLM 서버(127.0.0.1). 클라이언트가 LLM 서버에 직접 접속하지 못하게 막는 것까지가 설치입니다(아래 "우회 차단").

## 1. 바이너리 설치 (Linux, macOS)

```sh
curl -fsSL https://raw.githubusercontent.com/qmdch1/llm-shield/main/install.sh | sh
shield --version
```

- root면 `/usr/local/bin`, 아니면 `~/.local/bin`에 설치합니다. 릴리스 바이너리는 SHA-256 검증 후 설치합니다.
- 옵션: `--version vX.Y.Z`(특정 버전), `--prefix DIR`(`DIR/bin`에 설치), `--from-source`(cargo로 빌드; Rust 1.94 이상 필요).
- 예: `curl -fsSL .../install.sh | sh -s -- --version v0.1.0 --prefix /opt/shield`

### 설정 생성

```sh
shield init --detect          # localhost의 LLM 서버를 찾아 설정, API 키, 관리자 토큰 생성
```

- 서버가 다른 곳에 있으면 `--upstream http://HOST:PORT`를 사용합니다.
- 주요 옵션: `--listen 0.0.0.0:8443`, `--admin 127.0.0.1:9000`, `--out PATH`, `--data-dir DIR`, `--shadow`(기록만 하고 차단하지 않음), `--webhook URL [--webhook-secret S]`, `--tls-cert/--tls-key`, `--json`, `--print`(저장 없이 미리보기), `--force`(덮어쓰기, 키와 토큰이 새로 발급됨).
- root로 실행하면 `/etc/shield/shield.yaml`, `/var/lib/shield`에, 일반 사용자는 `./shield.yaml`, `./shield-data`에 생성합니다.
- 클라이언트 API 키와 관리자 토큰은 **출력에 한 번만** 표시됩니다(파일은 `secrets/` 아래, 권한 0600). 설정 파일에는 SHA-256 해시만 저장됩니다.

### 실행

systemd (root):

```sh
shield init --detect --systemd        # /etc/systemd/system/shield.service 생성
systemctl daemon-reload && systemctl enable --now shield
```

직접 실행:

```sh
shield --config ./shield.yaml --check     # "configuration OK" 확인
shield --config ./shield.yaml
```

### 점검

```sh
shield doctor --config ./shield.yaml                              # 설정, 업스트림, 권한, 노출 점검
SHIELD_API_KEY=sk-shield-... shield doctor --config ./shield.yaml --self-test
```

`--self-test`는 정상 요청이 2xx, 프롬프트 인젝션 요청이 403, 키 없는 요청이 401인지 확인합니다. 실패 시 종료 코드가 0이 아닙니다. `--json`으로 기계 판독 출력, `--model NAME`으로 모델 지정이 가능합니다.

## 2. Docker

```sh
docker compose -f deploy/docker/compose.ollama.yml up -d ollama
docker compose -f deploy/docker/compose.ollama.yml run --rm --no-deps shield \
  init --upstream http://ollama:11434 --out /etc/shield/shield.yaml --data-dir /var/lib/shield --json
docker compose -f deploy/docker/compose.ollama.yml up -d shield
```

vLLM은 `compose.vllm.yml`을 사용합니다. 두 파일 모두 LLM 서버는 내부 네트워크에만 연결되고 Shield의 8443만 외부에 게시됩니다. 이미지: `ghcr.io/qmdch1/llm-shield:latest`. 자세한 절차와 모델 다운로드 방법은 각 compose 파일 상단 주석을 참고하세요.

## 3. 소스에서 빌드

```sh
git clone https://github.com/qmdch1/llm-shield && cd llm-shield
cargo build --release -p shield          # 결과: target/release/shield
```

Rust 1.94 이상이 필요합니다.

## 4. 우회 차단 (중요)

Shield를 거치지 않고 LLM 서버에 직접 접속할 수 있으면 보호가 되지 않습니다.

- LLM 서버를 `127.0.0.1`에만 바인딩: Ollama `OLLAMA_HOST=127.0.0.1:11434`, vLLM/SGLang/llama.cpp `--host 127.0.0.1`, TGI `--hostname 127.0.0.1`.
- 또는 방화벽으로 LLM 포트 차단(예: `ufw deny 11434/tcp`).
- `shield doctor`가 업스트림 포트가 비루프백 주소에서도 열려 있으면 `bypass` 경고를 냅니다.
- TLS 없이 `0.0.0.0:8443`을 공개하면 평문 HTTP입니다. 신뢰 구간 밖에 노출하려면 `--tls-cert/--tls-key` 또는 TLS 종단 프록시를 사용하세요.

## 5. 클라이언트 설정

`<KEY>`는 `shield init`이 출력한 클라이언트 API 키, `<HOST>`는 Shield 서버 주소입니다.

Python (OpenAI SDK):

```python
from openai import OpenAI
client = OpenAI(base_url="http://<HOST>:8443/v1", api_key="<KEY>")
print(client.chat.completions.create(
    model="MODEL", messages=[{"role": "user", "content": "안녕"}]
).choices[0].message.content)
```

JavaScript:

```js
import OpenAI from "openai";
const client = new OpenAI({ baseURL: "http://<HOST>:8443/v1", apiKey: "<KEY>" });
const r = await client.chat.completions.create({
  model: "MODEL", messages: [{ role: "user", content: "안녕" }],
});
console.log(r.choices[0].message.content);
```

curl:

```sh
curl http://<HOST>:8443/v1/chat/completions \
  -H "Authorization: Bearer <KEY>" -H "Content-Type: application/json" \
  -d '{"model":"MODEL","messages":[{"role":"user","content":"안녕"}]}'
```

환경 변수 방식 도구: `OPENAI_BASE_URL=http://<HOST>:8443/v1`, `OPENAI_API_KEY=<KEY>`.

## 6. 업그레이드

- 바이너리: `install.sh`를 다시 실행(같은 옵션)한 뒤 `systemctl restart shield`. 설정과 키는 유지됩니다(`shield init`을 `--force` 없이 재실행하면 덮어쓰지 않고 거부).
- Docker: `docker compose -f deploy/docker/compose.ollama.yml pull shield && docker compose -f deploy/docker/compose.ollama.yml up -d shield`
- 업그레이드 후 `shield doctor --self-test`로 확인하세요.

## 7. 제거

```sh
systemctl disable --now shield; rm -f /etc/systemd/system/shield.service && systemctl daemon-reload
rm -f /usr/local/bin/shield ~/.local/bin/shield
rm -rf /etc/shield /var/lib/shield      # 설정, 키, 히스토리 DB (복구 불가; 감사 보존이 필요하면 /var/lib/shield는 남기세요)
docker compose -f deploy/docker/compose.ollama.yml down -v    # Docker 사용 시 (-v는 볼륨도 삭제)
```

제거 전에 클라이언트를 LLM 서버 원래 주소로 되돌리고, 바인딩과 방화벽 변경도 원복하세요.
