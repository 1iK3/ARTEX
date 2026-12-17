# Kali 审计镜像部署与使用指南

本文覆盖 `Dockerfile.kali-audit` 构建的完整审计运行时：ARTEX 后端与前端、Kali 工具链、CodeGraph / CodeQL / Joern、Codex / OpenCode / Claude Code、sapper-v2、CTF skills，以及首次启动即初始化的干净 PostgreSQL 数据库。

镜像还内置 Kali `wordlists`（`/usr/share/wordlists` 下的 rockyou、dirb、dirbuster、wfuzz 等常用字典）和 `hydra`、`john`、`hashcat`、`dirsearch`。完整 SecLists 体积接近 2GB，未默认打包；需要时可在容器内自行安装。

## 1. 前置条件

- Docker 24+，建议预留 25GB 以上磁盘空间；镜像约 9.6GB，解压和构建缓存需要额外空间。
- Docker Compose v2 插件或 v1 均可；下文优先使用 `docker compose`，旧环境可替换为 `docker-compose`。
- 端口：`8787`（Web/API）、`8788`（代理，仅绑定本机）。
- 至少配置一个可用 LLM 凭据：Codex/OpenCode 登录态或 `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`。

## 2. 构建镜像

在仓库根目录执行：

```bash
git clone https://github.com/1iK3/ARTEX.git
cd ARTEX
git checkout feat/code-audit

docker build --pull \
  -f Dockerfile.kali-audit \
  -t artex-kali-audit:feat-code-audit-v4 \
  .
```

如果环境缺少 Buildx，改用经典构建器：

```bash
DOCKER_BUILDKIT=0 docker build \
  -f Dockerfile.kali-audit \
  -t artex-kali-audit:feat-code-audit-v4 \
  .
```

PowerShell 写法：

```powershell
$env:DOCKER_BUILDKIT = "0"
docker build -f Dockerfile.kali-audit -t artex-kali-audit:feat-code-audit-v4 .
```

常用构建参数：

```bash
docker build \
  -f Dockerfile.kali-audit \
  -t artex-kali-audit:feat-code-audit-v4 \
  --build-arg NPM_REGISTRY=https://registry.npmjs.org \
  --build-arg GOPROXY=https://proxy.golang.org,direct \
  --build-arg GITHUB_PROXY= \
  --build-arg CTF_SUPER_HUB_REF=7715719738578b36b0a84b74aeb0de41bda0eaae \
  --build-arg CTF_SKILLS_REF=aabc3ef61db9231ba7005e90b11c7b9bcde410f9 \
  .
```

`ctf-super-hub` 与 `ctf-skills` 会在构建时从 GitHub 拉取固定 commit，不依赖仓库里的本地拷贝；更新时请同步修改 `Dockerfile.kali-audit` 中的默认 ref。

## 3. 启动与验证

```bash
mkdir -p workspaces
docker compose -f docker-compose.kali-audit.yml up -d
docker compose -f docker-compose.kali-audit.yml ps
curl -fsS http://127.0.0.1:8787/api/health
```

浏览器访问：

```text
http://127.0.0.1:8787
```

查看日志：

```bash
docker compose -f docker-compose.kali-audit.yml logs -f artex-kali-audit
```

## 4. 数据与持久化

| 容器路径 | Compose 卷 | 用途 |
|---|---|---|
| `/app/data` | `artex-data` | ARTEX 应用数据、JWT、worker 配置 |
| `/var/lib/postgresql/data` | `artex-pgdata-clean` | 内置 PostgreSQL 数据库 |
| `/workspaces` | `./workspaces` | 目标代码、CTF 附件、审计工作区 |

镜像在构建阶段初始化了一份已应用 schema 的 PostgreSQL 数据目录。第一次使用空的 `artex-pgdata-clean` 卷时，Docker 会把这份干净数据库复制进卷；后续重启、重建容器都会保留数据。

默认内置数据库连接串：

```text
postgres://artex:artex@127.0.0.1:5432/artex?sslmode=disable
```

可通过环境变量覆盖账号、密码、库名和端口：

```bash
POSTGRES_USER=artex
POSTGRES_PASSWORD=change-me
POSTGRES_DB=artex
POSTGRES_PORT=5432
```

如果使用外部 PostgreSQL，在 `.env` 或环境中设置 `ARTEX_PG_DSN`，入口脚本会跳过内置 PostgreSQL：

```bash
ARTEX_PG_DSN=postgres://user:password@host:5432/artex?sslmode=disable
docker compose -f docker-compose.kali-audit.yml up -d
```

外部数据库需要能被容器访问，且连接账号需要有执行 `db/schema.sql` 的权限。ARTEX 启动时会幂等执行 schema 初始化。

## 5. Codex 与 OpenCode worker 配置

### API Key 方式

`docker-compose.kali-audit.yml` 已透传以下变量：

```bash
OPENAI_API_KEY=sk-...
ANTHROPIC_API_KEY=sk-ant-...
ARTEX_LLM_PROVIDER=...
ARTEX_LLM_MODEL=...
ARTEX_LLM_BASE_URL=...
ARTEX_LLM_PROXY=...
```

在任务创建页选择 Codex 或 OpenCode 作为 worker，或通过代码审计 API 的 `audit.worker` 配置指定。

### 复用宿主机登录态

入口脚本会把以下运行时目录链接到 `/app/data/.worker-config`，使登录态和 skill 配置在容器重建后仍保留：

```text
/app/data/.worker-config/codex                -> /root/.codex
/app/data/.worker-config/opencode/config      -> /root/.config/opencode
/app/data/.worker-config/opencode/data        -> /root/.local/share/opencode
```

Linux / WSL 宿主机示例：

```bash
cid="$(docker compose -f docker-compose.kali-audit.yml ps -q artex-kali-audit)"

docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit \
  mkdir -p /app/data/.worker-config/codex \
           /app/data/.worker-config/opencode/config \
           /app/data/.worker-config/opencode/data

docker cp "$HOME/.codex/." "$cid:/app/data/.worker-config/codex/"
docker cp "$HOME/.config/opencode/." "$cid:/app/data/.worker-config/opencode/config/"
docker cp "$HOME/.local/share/opencode/." "$cid:/app/data/.worker-config/opencode/data/"

docker compose -f docker-compose.kali-audit.yml restart artex-kali-audit
```

Windows PowerShell 示例：

```powershell
$cid = docker compose -f docker-compose.kali-audit.yml ps -q artex-kali-audit
docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit mkdir -p `
  /app/data/.worker-config/codex `
  /app/data/.worker-config/opencode/config `
  /app/data/.worker-config/opencode/data

docker cp "$env:USERPROFILE\.codex\." "${cid}:/app/data/.worker-config/codex/"
docker cp "$env:USERPROFILE\.config\opencode\." "${cid}:/app/data/.worker-config/opencode/config/"
docker cp "$env:USERPROFILE\.local\share\opencode\." "${cid}:/app/data/.worker-config/opencode/data/"

docker compose -f docker-compose.kali-audit.yml restart artex-kali-audit
```

也可以先创建上述目录并重启容器，再在容器内登录：

```bash
docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit codex login
docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit opencode auth login
```

验证 CLI：

```bash
docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit codex --version
docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit opencode --version
```

高权限 worker 会启用外部 CLI 自带的 Bash、文件、网络与本地工具能力。ARTEX 不为它提供额外沙箱、凭据隔离或动作级审计；只应在可信目标、可信登录态和接受审计风险时使用。

## 6. CTF / security skills

### ARTEX 原生 Skill（`/app/skills`）

镜像内置 54 个 ARTEX 原生 Skill，来源与固定 commit 见 [`skills/THIRD_PARTY_SKILLS.md`](../skills/THIRD_PARTY_SKILLS.md)。核心分组：

- **递进线索链**：`progressive-web-clue-chain`、`brainstorming`
- **CTF 总控与分类**：`ctf-super-hub`、`ctf-methodology`、`ctf-web`、`ctf-pwn`、`ctf-reverse`、`ctf-crypto`、`ctf-forensics`、`ctf-ai-ml`、`ctf-malware`、`ctf-misc`、`ctf-osint`、`ctf-writeup`
- **Web/API 深度技巧**：SQLi、XSS、SSTI、SSRF、IDOR、JWT、OAuth、账户接管、上传、路径穿越、命令注入、CSRF、反序列化、请求走私、Host Header、XXE、WebSocket、GraphQL、BOLA、认证、业务逻辑、竞态、限速绕过、Web/API checklist
- **阶段化渗透与报告**：`pentest-engagement-planner`、`pentest-recon-osint`、`pentest-web-app-attacker`、`pentest-priv-escalation`、`pentest-report-generator`
- **Agent 方法论**：`security-agent-patterns`、`security-agent-landscape`

默认阶段启用：

| Agent / 阶段 | 默认可见 Skill |
|---|---|
| planner | CTF 总控/方法论、递进线索链、Agent 方法论、PTES 规划/侦察/Web/提权 |
| worker | CTF 分类、Web/API 深度技巧、递进线索链、Agent 方法论、PTES 执行相关 Skill |
| pentest | 全部安全 Skill |
| reporter | `pentest-report-generator`、`ctf-writeup` |
| goals | `ctf-super-hub`、`pentest-engagement-planner` |
| mainagent / auto | CTF 总控与 Agent 方法论入口 |

`playwright-cli` 与 `scopesentry` 仍保持默认隐藏，需在系统 Skill 页按需启用。重建时运行 `scripts/import-security-skills.sh` 会从固定 commit 重新导入第三方 Skill。

验证：

```bash
docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit \
  bash -lc 'find /app/skills -mindepth 2 -maxdepth 2 -name SKILL.md | wc -l'
```

### Codex / OpenCode worker skills

镜像同时内置：

- `ctf-skills`：12 个分类 skill，安装到 `/root/.agents/skills`。
- `ctf-super-hub`：固定 commit 保存到 `/opt/ctf-super-hub`，首次启动复制到 `/root/.codex/skills` 和 `/root/.config/opencode/skills`。

由于 Codex / OpenCode 配置目录被持久化到 `/app/data/.worker-config`，首次启动安装后的 skills 也会随卷保留。

验证：

```bash
docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit \
  bash -lc 'find /root/.agents/skills -mindepth 2 -maxdepth 2 -name SKILL.md | wc -l'

docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit \
  bash -lc 'test -f /root/.codex/skills/ctf-super-hub/SKILL.md && echo codex-ok'

docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit \
  bash -lc 'test -f /root/.config/opencode/skills/ctf-super-hub/SKILL.md && echo opencode-ok'
```

## 7. sapper-v2

镜像已内置 `/usr/local/bin/sapper`。默认通过 `codex-wrapper` 把 sapper 的 agent 调用转发到 Codex CLI：

```text
SAPPER_BIN=codex-wrapper
SAPPER_MODEL=deepseek-v4.1-flash
SAPPER_ROOT=/workspaces
```

进入容器后可按项目方式运行：

```bash
docker compose -f docker-compose.kali-audit.yml exec artex-kali-audit bash
cd /workspaces/my-case

sapper setup --goal "assess http://target" --agents
sapper status
sapper dispatch reason
sapper auto --skip-permissions --verify
```

更换模型：

```bash
SAPPER_MODEL=your-model sapper auto --skip-permissions
```

### ARTEX 原生复杂链路与反死循环

- **链路综合**：ARTEX planner 会把 JS/路由/隐藏 API 等前端线索与鉴权、上传、SSRF、文件读写、RCE 等后端原语关联；组合步骤通过 `parent_ids` 引用多个事实，表示必须组合利用。
- **失败复盘**：blocked/exhausted 意图必须先查看 worker trace，再派“接续下一步/换 payload/换入口/换权限边界”的新意图；同一方向连续两次失败后必须转向本质不同的链路或资产。
- **意图去重**：`add_intent` 会拒绝 active 重复和原样重派已结束意图，避免换措辞循环执行同一方向。
- **分步执行**：worker 确认中间原语后立即写回具体桥接信息（endpoint、请求体、cookie/token、用户 ID、文件名、服务端路径），由 planner 综合多个事实派发下一跳。

完整命令、图模型和安全注意事项见 [`docker/kali-audit/sapper-v2/README.zh-CN.md`](../docker/kali-audit/sapper-v2/README.zh-CN.md)。

## 8. 导入与导出镜像

导出：

```bash
docker save artex-kali-audit:feat-code-audit-v4 \
  -o artex-kali-audit-feat-code-audit-v4.tar

sha256sum artex-kali-audit-feat-code-audit-v4.tar \
  > artex-kali-audit-feat-code-audit-v4.tar.sha256
```

导入：

```bash
docker load -i artex-kali-audit-feat-code-audit-v4.tar
docker compose -f docker-compose.kali-audit.yml up -d
```

不用 Compose 时可直接运行：

```bash
docker run -d --name artex-kali-audit \
  -p 8787:8787 \
  -p 127.0.0.1:8788:8788 \
  -v artex-data:/app/data \
  -v artex-pgdata-clean:/var/lib/postgresql/data \
  -v "$PWD/workspaces:/workspaces" \
  --restart unless-stopped \
  artex-kali-audit:feat-code-audit-v4
```

## 9. 重置干净数据库

只重置 PostgreSQL：

```bash
docker compose -f docker-compose.kali-audit.yml down
docker volume ls --format '{{.Name}}' | grep artex-pgdata-clean
docker volume rm artex_artex-pgdata-clean
docker compose -f docker-compose.kali-audit.yml up -d
```

如果卷名前缀不同，请使用上一步 `grep` 输出的实际名称。`docker compose down -v` 会同时删除 `artex-data` 与 PostgreSQL 卷，适合完全初始化，但会丢失应用数据与 worker 登录态。

## 10. 常见问题

- **健康检查失败**：先看 `docker compose ... logs -f artex-kali-audit`，确认 PostgreSQL 初始化和应用启动日志。
- **构建下载 GitHub 超时**：使用 `GITHUB_PROXY`，或网络可用时设为空走直连。
- **构建器报 Buildx 缺失**：使用 `DOCKER_BUILDKIT=0 docker build ...`。
- **导入镜像后仍是旧数据**：说明 `artex-pgdata-clean` 卷已存在；按第 9 节删除该卷即可得到镜像内置的干净库。
- **外部 worker 无权限**：检查卷内 Codex/OpenCode 登录态、API Key，以及目标目录是否在 `/workspaces` 下。
