# 🚀 Telegram 双向机器人 Cloudflare Worker

[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-FFC425?logo=cloudflare)](https://workers.cloudflare.com/)
[![Telegram Bot API](https://img.shields.io/badge/Telegram-Bot_API-3AB3E0?logo=telegram)](https://core.telegram.org/bots/api)
[![D1 Database](https://img.shields.io/badge/D1-Database-FFC425?logo=cloudflare)](https://developers.cloudflare.com/d1)

> **私聊托管与防广告解决方案** - 通过 Cloudflare Worker + D1 数据库构建的 Telegram 双向机器人，支持六种验证模式、CAS 云黑名单、首链拦截与可视化协管系统

## ✨ 项目简介

这是一个基于 **Cloudflare Worker** 和 **D1 数据库** 构建的 Telegram 双向机器人：用户私聊 Bot，消息自动转发到管理员群组的话题（Topic）中，管理员在话题里回复即可与用户沟通，个人账号全程不暴露。

最新版（v3.8）在原有话题转发、CRM 备注、聚合收件箱的基础上，加入了 **六种验证模式**（Cloudflare Turnstile / Google reCAPTCHA / 问答 / 表情找不同 / 常识题 / 关闭）、**CAS 云黑名单**、**陌生人首链拦截**、**蜜罐陷阱按钮** 与 **广告词变形还原匹配**，专门针对私聊广告号。

---

## 📂 选哪个文件？

仓库里有三个 JS 文件，**新部署直接用第三个**，前两个是旧版留档：

| 文件 | 版本 | 说明 |
| :--- | :--- | :--- |
| `TG_Chat_Bot-D1.js` | 基础版 | 最早的版本，只有话题转发等基础功能 |
| `TG_Chat_Bot-D1(图像验证+消息撤回).js` | v3.71 | 加入 SVG 图像验证码、关闭话题批量撤回 |
| **`TG_Chat_Bot-D1(图像验证+消息撤回+CAS 云黑名单).js`** | **v3.8（推荐）** | 在 v3.71 基础上加入六种验证模式、CAS 云黑名单、首链拦截、蜜罐按钮、变形广告词匹配，并修复多处问题 |

从旧版升级：直接用新文件全量覆盖 Worker 代码重新部署即可，D1 绑定、环境变量、Webhook 都不用改，面板设置和屏蔽词保存在数据库里不会丢。

---

### 🔥 版本特性

| 特性 | 说明 |
| :--- | :--- |
| 🛡️ **六种验证模式** | Turnstile 网页验证（可叠加 SVG 算式图形验证码）、问答验证、表情 3x3 找不同、常识题 2x2、表情失败后升级 Turnstile、关闭验证，面板一键切换，无需重新部署 |
| 🚫 **CAS 云黑名单** | 新用户首次 `/start` 时查询 Combot CAS 云黑名单，命中者强制走最严验证（默认关闭，需在面板开启） |
| 🔗 **首链拦截** | 陌生人第一次发外链时先扣下，管理员在话题里点「放行/拒绝」后才决定是否转发（默认关闭，需在面板开启） |
| 🍯 **蜜罐陷阱按钮** | 表情/常识题验证键盘里藏一个陷阱按钮，脚本乱点即刻拉黑并在黑名单话题留卡 |
| 🧩 **变形广告词匹配** | 全角、零宽字符、加空格拆字等变形写法会被还原后再匹配屏蔽词（如「加 群」也能命中「加群」） |
| 💬 **双向客服会话** | 基于 Telegram 论坛话题实现单人单话题隔离，支持实时双向转发沟通 |
| 🗑️ **双向撤回** | 关闭群话题自动批量撤回 Bot 发给该用户的消息，或用 `/recall <用户ID>` 手动撤回（受 Telegram 48 小时删除限制） |
| 👍 **已送达回执** | 消息成功转入后台话题后，自动给用户原消息贴 Reaction 表情回执 |
| ✏️ **修改追踪** | 用户修改已发送的消息时，管理群对应话题会收到一条标注好的「用户修改了消息」通知（附修改后的内容） |
| 🔔 **未读聚合收件箱** | `🔔 未读消息` 话题中每人只保留一张通知卡片，点「已阅」消除，点按钮直达该用户话题 |
| 👮 **分级协管** | 主管理员专属控制面板；协管员可回复消息、改备注、置顶、屏蔽/解封用户，但不能打开控制面板 |
| 🛠️ **消息过滤** | 可独立拦截转发、媒体、语音、贴纸、链接等类型；屏蔽词命中 5 次自动封禁 |
| 🌙 **营业管理** | 一键切换营业/休息模式，休息时自动回复预设忙碌提示（带防抖） |

---

## 🧰 核心功能详解

### 1. 🛡️ 验证系统
- **六种模式面板切换**：`turnstile`（网页验证，默认）/ `qa`（问答）/ `emoji`（表情找不同）/ `quiz`（常识题）/ `emoji_then_turnstile`（表情失败 2 次升级网页验证）/ `off`（关闭）
- **网页验证可叠加**：Turnstile 模式下可再开启 SVG 算式图形验证码，双重拦截（表情/常识题模式下图形验证码不运行）
- **CAS 云黑名单**：默认关闭，在面板开启后，新用户首次 `/start` 会查询 CAS，命中者被强制走最严验证；查询失败自动放行，不影响正常用户
- **首链拦截**：默认关闭，在面板开启后，陌生人第一次发的外链会被扣下等管理员放行，放行过一次后该用户发链接不再拦截

### 2. 👮 协管权限系统
- **主管理员**（`ADMIN_IDS` 里的 ID）：拥有全部权限，可打开控制面板、增删协管、使用 `/reset`
- **协管员**（面板里添加）：可回复消息、改备注、置顶、屏蔽/解封用户；**不能**打开控制面板
- **可视化管理**：协管面板直观展示所有协管 ID，点击即可删除
- 注意：在管理群里回复用户要求账号 ID 在主管理员或协管名单内，仅仅加入管理群是不够的

### 3. 📨 双向消息中继
- **自动话题**：每个用户的私聊消息自动在管理员群组创建独立话题
- **无感回复**：管理员在话题内直接回复，机器人自动转发给用户；用户回复自动转入对应话题
- 注意：不要在话题里**编辑**已发出的回复（编辑会被当作一条新回复再发给用户），发错了直接再发一条，或关闭话题/`/recall` 撤回

### 4. 📇 CRM 客户管理系统
- **智能备注**：管理员点击资料卡 ✏️ 按钮为用户打标签，备注模式下回复 `/clear` 可删除当前备注
- **资料卡追踪**：话题顶部置顶最新用户资料卡（含 ID、用户名、注册时间及备注）

### 5. 📥 聚合收件箱
- **防刷屏**：无论用户发送多少消息，「🔔 未读消息」话题中每人只保留一张通知卡片，新消息只更新卡片预览
- **已阅消除**：点击「已阅」后卡片消除，该用户下次发消息会生成一张新卡片

### 6. 🚫 黑名单系统
- **留卡提醒**：手动屏蔽、屏蔽词命中 5 次自动封禁、或点中蜜罐按钮时，都会在「🚫 黑名单」话题生成卡片并通知管理员
- **一键解封**：在个人话题或黑名单话题点击解封即可恢复
- 被封禁用户无法自助解除，发 `/start` 只会收到已被屏蔽的提示，必须由管理员解封或 `/reset`

### 7. 🌙 营业状态管理
- **一键切换**：在面板中切换「营业中」或「休息中」
- **自动回复**：休息模式下用户发消息收到预设忙碌提示（内置防抖，避免重复打扰）

### 8. 🔤 屏蔽词规则
- 普通屏蔽词按**字面匹配**：填 `[VIP]` 就只拦带方括号的 `[VIP]`，填 `C++` 就只拦 `C++`，不会误伤正常消息
- 需要正则时加 `re:` 前缀，如 `re:加.*群`（从更旧版本升级的注意：以前没加前缀的正则词现在按字面匹配，需要补上 `re:`）
- 变形写法（全角、零宽字符、拆字加空格）会被还原后匹配，广告号很难绕过

---

## 🛠️ 部署指南（保姆级教程）

### 📋 准备工作
1. [Cloudflare 账号](https://dash.cloudflare.com/)
2. Telegram Bot Token（通过 [@BotFather](https://t.me/BotFather) 获取）
3. Telegram 管理员群组 ID（必须是**开启话题功能的超级群组**，ID 以 `-100` 开头，通过 [@raw_data_bot](https://t.me/raw_data_bot) 获取）
4. 管理员 ID（你自己的 TG ID，通过 [@raw_data_bot](https://t.me/raw_data_bot) 获取）

> 💡 **升级超级群组技巧**（不公开群组方法）：
> 1. 将群组的 **新成员是否可见消息记录** 设置为 **可见**
> 2. 在 **管理员权限** 中细分权限，关闭 bot 用不上的权限

---

### 步骤一：创建 D1 数据库
1. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com/)
2. 导航至 **存储和数据库 → D1 数据库**
3. 点击 **创建数据库**，命名为 `tg-bot-db`（或自定义名称）
4. **无需**进行其他操作（代码会自动建表）

### 步骤二：创建 Worker
1. 进入 **Workers 和 Pages → 创建 Worker**
2. 命名 Worker（例如 `tg-contact-bot`）→ 点击 **部署**
3. 点击 **编辑代码**
4. **全量覆盖**：删除所有默认代码，将 [`TG_Chat_Bot-D1(图像验证+消息撤回+CAS 云黑名单).js`](https://github.com/gg949/TG_Chat_Bot-D1/blob/main/TG_Chat_Bot-D1(%E5%9B%BE%E5%83%8F%E9%AA%8C%E8%AF%81%2B%E6%B6%88%E6%81%AF%E6%92%A4%E5%9B%9E%2BCAS%20%E4%BA%91%E9%BB%91%E5%90%8D%E5%8D%95).js) 的完整代码粘贴进去
5. **点击部署**，进行下一步配置

### 步骤三：绑定 D1 数据库
1. 在代码编辑页面左侧/上方找到 **设置 (Settings) 或 绑定 (Bindings)**
2. 添加 D1 数据库绑定：
   - **变量名称 (Variable Name)**：`TG_BOT_DB`（必须严格匹配大小写）
   - **数据库**：选择步骤一创建的数据库
3. 保存设置

### 步骤四：配置 Turnstile 验证（不用网页验证可跳过）
1. 在 Cloudflare 侧边栏选择 **Turnstile → 添加站点**
2. 填写配置：
   - **站点名称**：任意（如 `tg-bot-verification`）
   - **域**：填写 Worker 域名（例如 `your-worker.your-subdomain.workers.dev` 或 `workers.dev`）
   - **模式**：选择 **托管 (Managed)**
3. 创建后复制 **站点密钥 (Site Key)** 和 **密钥 (Secret Key)** 备用

### 步骤五：配置环境变量
在 Worker 的 **设置 → 变量** 中添加以下 9 个变量：**前 5 个必填，后 4 个是网页验证码的密钥**（不用网页验证可以不填，见下方注意事项）：

| 变量名称 | 示例值 | 说明 |
|----------|--------|------|
| `BOT_TOKEN` | `12345:AAH...` | 你的 Bot Token |
| `ADMIN_IDS` | `123456,789012` | 管理员ID（多人用英文逗号分隔，**无空格**） |
| `ADMIN_GROUP_ID` | `-100123456789` | 开启话题的超级群组 ID |
| `WORKER_URL` | `https://xxx.workers.dev` | Worker 完整访问链接（**不带末尾斜杠**） |
| `TELEGRAM_WEBHOOK_SECRET` | `mRD0p7...` | 生成随机字符即可 |
| `TURNSTILE_SITE_KEY` | `0x4AAAA...` | 步骤四获取的 Turnstile 站点密钥 |
| `TURNSTILE_SECRET_KEY` | `0x4AAAA...` | 步骤四获取的 Turnstile 密钥 |
| `RECAPTCHA_SITE_KEY` | `6LAAAA...` | [Google reCAPTCHA v2](https://www.google.com/recaptcha/admin) 站点密钥 |
| `RECAPTCHA_SECRET_KEY` | `6LAAAA...` | [Google reCAPTCHA v2](https://www.google.com/recaptcha/admin) 密钥 |

> ⚠️ **重要**：
> - 验证码密钥是**成对**的：Turnstile 用 `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET_KEY`，reCAPTCHA 用另外一对，只填一个会验证失败
> - **如果后 4 个变量都不填**，部署后必须先在控制面板把验证模式切到问答/表情/常识题/关闭，否则默认的 Turnstile 模式会因为没密钥而让所有用户卡在验证页
> - Google reCAPTCHA 需自行在 [Google reCAPTCHA Admin Console](https://www.google.com/recaptcha/admin) 创建（选择 **v2 Checkbox** 类型）
> - 建议把 `BOT_TOKEN`、两个 `*_SECRET_KEY` 和 `TELEGRAM_WEBHOOK_SECRET` 设置为**机密 (Secret)** 类型，保存后在面板里不可见，更安全
> - 所有变量值**不要包含空格或引号**，填完点击 **部署 (Deploy)** 使配置生效

### 步骤六：设置 Webhook
在浏览器地址栏输入以下 URL 并回车（替换 `<你的BOT_TOKEN>`、`<你的WORKER_URL>` 和 `<你的TELEGRAM_WEBHOOK_SECRET>`）：
```bash
https://api.telegram.org/bot<你的BOT_TOKEN>/setWebhook?url=<你的WORKER_URL>/&secret_token=<你的TELEGRAM_WEBHOOK_SECRET>
```
✅ **成功响应**：
```json
{"ok":true,"result":true,"description":"Webhook was set"}
```

### 步骤七：开启防广告开关（推荐）
部署完成后，主管理员私聊 Bot 发 `/start` 打开控制面板，建议开启：
- **CAS 云黑名单**：默认关闭，开启后命中云黑名单的广告号会被强制走最严验证
- **首链拦截**：默认关闭，开启后陌生人第一次发的外链先扣下等你放行

> 💡 可选：在 Worker 的 **设置 → 触发器** 里添加一个每小时的 Cron 触发器，代码会自动清理过期数据；不加也不影响正常使用。

---

## ❓ 常见问题解答

| 问题现象 | 可能原因 | 解决方案 |
|----------|----------|----------|
| `[说明1] 系统忙，请稍后再试` | 1. 机器人未获得足够权限<br>2. 群组ID错误<br>3. 群组未升级为超级群组<br>4. 未开启话题功能 | 1. 检查群组是否为超级群组<br>2. 确认群组设置中 **开启话题**<br>3. 通过 [@raw_data_bot](https://t.me/raw_data_bot) 检查群组状态 |
| `[说明2] 私聊BOT/start无反应` | `BOT_TOKEN` 配置错误 | 1. 重新从 @BotFather 获取 Token<br>2. 检查环境变量是否有拼写错误<br>3. 重新设置 webhook |
| `[说明3] 回复消息无反应` | `ADMIN_IDS` 配置错误，或回复者不在管理员/协管名单内 | 1. 通过 [@raw_data_bot](https://t.me/raw_data_bot) 确认你的 TG ID<br>2. 检查环境变量中 ID 是否正确且无空格<br>3. 协管需由主管理员在面板添加后才能回复 |
| `[说明4] 点击配置菜单出现ERROR` | D1 数据库未绑定或变量名错误 | 1. 检查绑定变量名是否为 `TG_BOT_DB`（大小写敏感）<br>2. 确认数据库已正确创建 |
| `[说明5] 用户卡在验证页/验证页报错` | 没填验证码密钥，但验证模式还是默认的 Turnstile | 填好 Turnstile 或 reCAPTCHA 密钥对；或在面板把验证模式切到问答/表情/常识题/关闭 |
| `[说明6] 屏蔽词误伤正常消息` | 旧版本正则匹配问题 | 升级到 v3.8 后屏蔽词按字面匹配；需要正则的词加 `re:` 前缀 |

---

## 🙏 致谢

本项目 fork 自 [huliyoudiangou/TG_Chat_Bot-D1](https://github.com/huliyoudiangou/TG_Chat_Bot-D1)（其上游为 [moistrr/TGbot-D1](https://github.com/moistrr/TGbot-D1)），在此基础上加入了多模式验证、CAS 云黑名单与首链拦截等防广告功能。

## 📜 许可证
本项目采用 [MIT 许可证](LICENSE) - 详情请参阅 LICENSE 文件

---

> **💡 提示**：部署完成后，向机器人发送 `/start` 即可体验完整功能！
> 遇到问题？请在 [Issues](https://github.com/gg949/TG_Chat_Bot-D1/issues) 提交详细日志。

**🌟 给项目一个 Star 吧！您的支持是我们持续更新的动力！**
[![GitHub stars](https://img.shields.io/github/stars/gg949/TG_Chat_Bot-D1?style=social)](https://github.com/gg949/TG_Chat_Bot-D1)
