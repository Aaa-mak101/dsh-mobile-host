# 灵机 Lingji · 手机端宿主插件（dsh-mobile-host）

一个 DSH 插件：在你自己的电脑上开一个固定端口，把 DSH 里的会话、消息、审批、模型列表
通过 HTTP 给手机 App 用。电脑和手机都在你自己手上，服务器只做会合点，不存会话。

> 当前配套 App：`com.dshtool.mobile`（Android 8.0+）。插件与 App 的版本对应关系见文末。

---

## 一、先看这一条（否则一定连不上）

**请先停用 `dsh-mobile-plugin`（原版插件），两者会抢 51888 端口和同一套 RPC，同时启用会互相踩。**

判断方法：DSH 插件列表里如果同时有 `dsh-mobile-plugin` 和 `dsh-mobile-host`，停用前者后重启 DSH。
插件启动后也可以用健康检查看有没有撞车：

```
GET http://127.0.0.1:51888/api/phone/v1/health
```

返回体里 `"duplicatePlugin":{"detected":false}` 表示没有撞车；`detected:true` 时按提示停用原版插件。

---

## 二、环境要求

| 项 | 要求 |
|---|---|
| DSH | `>= 0.2.0-0`（插件通过 `dsh.bundle.patch` 装配） |
| Node | `>= 18`（DSH 自带运行时，通常无需单独安装） |
| 端口 | 本机 **51888** 未被占用（可用 `LINGJI_PORT` 或插件配置里的 `port` 改） |
| 手机 | Android 8.0（API 26）及以上 |

---

## 三、安装

### 方式 A：DSH 桌面版插件页（推荐）

1. 打开 DSH → 插件（插件管理）
2. 搜索并安装 `dsh-mobile-host`
3. **重启 DSH**

### 方式 B：手工装进 profile

```powershell
# 1. 进入 DSH 的桌面 profile 目录
cd "$env:USERPROFILE\.dsh\profiles\desktop"

# 2. 安装插件（把 1.0.0 换成你要装的版本）
pnpm add dsh-mobile-host@1.0.0
```

3. 编辑同目录 `package.json`，在 `dsh.profile.bundles` 数组里加一行 `"dsh-mobile-host"`：

```json
"dsh": {
  "profile": {
    "bundles": [
      "...",
      "dsh-mobile-host"
    ]
  }
}
```

4. 重启 DSH。

> 如果提示找不到 `pnpm`，直接用方式 A，不要手动改 profile。

### 安装后自检

```powershell
curl.exe http://127.0.0.1:51888/api/phone/v1/health
```

期望：HTTP 200，且返回里 `"ok":true`、`"apiVersion":"1"`。
打不开说明插件没起来：先看 DSH 日志里有没有 `dsh-mobile-host` 的报错，再确认 51888 有没有被别的进程占用
（`netstat -ano | findstr 51888`）。

---

## 四、配对（手机首次连接）

手机端不允许"无令牌直接进首页"，必须配对一次。

1. **在电脑本机取 6 位配对码**（只允许回环地址取，公网打不到）：

```powershell
curl.exe http://127.0.0.1:51888/api/phone/v1/devices/pairing-code
```

返回示例：

```json
{"ok":true,"code":"123456","expiresAt":1797063576798,"ttlMs":299998,"attemptsLeft":5,"maxAttempts":5}
```

2. 手机上打开 App → 配对页 → 输入这 6 位码（5 分钟内有效，最多试 5 次，用后即失效）。
3. 配对成功后 App 会自动写入设备令牌（`tier=full`，可看会话、**可发消息**、可审批）。

### 高级 / 排障：手工贴令牌

只有在配对码路径不可用（例如 App 版本过旧）时才用。**必须在本机执行**，局域网/公网会返回 403：

```powershell
curl.exe -X POST http://127.0.0.1:51888/api/phone/v1/devices/issue `
  -H "Content-Type: application/json" `
  -d "{\"name\":\"我的手机\",\"tier\":\"full\"}"
```

返回体里的 `token` 明文只出现一次，粘到 App 的「高级 / 排障」里。

---

## 五、升级

- 插件：按新版本号重装（方式 A 里选新版本，或方式 B `pnpm add dsh-mobile-host@<新版本>`），重启 DSH。
- App：装新的 APK 覆盖安装即可（必须与旧包同一个签名，正式签名规则见 `派单-03` 的 C2）。

---

## 六、卸载

1. 从 `package.json` 的 `dsh.profile.bundles` 里删掉 `"dsh-mobile-host"`（方式 A 安装的则在插件页卸载）
2. 删依赖并重启 DSH：

```powershell
cd "$env:USERPROFILE\.dsh\profiles\desktop"
pnpm remove dsh-mobile-host
```

3. 残留数据（可选清理）：设备令牌库与归档清单在 `%USERPROFILE%\.dsh\lingji\` 下。

---

## 七、常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| `/health` 404 | 端口被别的服务占了，或路径少了 `/api/phone/v1` | `netstat -ano \| findstr 51888` 查占用；确认完整路径 |
| `/health` 200 但手机抽屉空白、提示「令牌无效」 | App 没有有效设备令牌（旧版本会假装已连接） | 按第四节重新配对；局域网下 `/devices/issue` 一定 403，只能用配对码 |
| 手机提示「配对码无效或已过期」 | 超过 5 分钟 / 已用过 / 试错 5 次 | 电脑端重新取码 |
| 同一个错误两个插件都报 | `dsh-mobile-plugin` 与 `dsh-mobile-host` 同时启用 | 停用原版插件后重启 DSH |
| 局域网连不上、手机和电脑不在一个网 | 需要同一局域网，或走中继/隧道 | 先用 `127.0.0.1` + `adb reverse` 验证插件本身没问题 |
| 会话列表很慢（秒级） | 历史问题，A 侧优化中 | 先看 `/sessions` 耗时，别反复重装 |

---

## 八、版本对应表

| 插件版本 | App 版本 | 接口 apiVersion | 说明 |
|---|---|---|---|
| 1.0.0 | 1.0.0 | 1 | 首发正式版（C1/C2/C3 收口后） |
| 0.1.0（旧） | 0.31.0 及以前 | 1 | 历史开发版，未发布 npm |

规则：
- 插件与 App 都按 `1.x.y` 语义化版本，**同一大版本内互相兼容**；
- 修订号 +1 = 修 bug / 调 UI，次版本 +1 = 加功能，主版本 +1 = 接口或架构不兼容；
- 发版只有一个入口：`release.ps1`（编译 → 签名 → 改名 → 写版本记录 → 输出 sha256）；
- App 连上后如果 `/health` 的 `apiVersion` 与自身期望不一致，应给出「插件版本过旧/过新，请升级」的可读提示（由 App 侧实现，见派单 02）。

---

## 九、已知限制

- 只支持单台电脑 ↔ 单台手机（多用户中继是后续 C7）。
- 公网目前走 frp TCP 明文 HTTP（HTTPS 是后续 C5），**不要在不可信网络下长期开公网**。
- 中继地址尚未自动下发（C6），需要手动填服务器地址。
