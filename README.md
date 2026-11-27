# 公共测量终端的单点退出

三个应用与跨设备的联邦会话记录的本地资料以 JSON 保存，全部身份、系统与输入均为合成。资料服务只回放各参与方提供的事实。

需要 Python 3.11 和 OpenSSL 3。运行 `python3 -m unittest discover -s tests -v` 核对项目资料、退出协调行为和本地接入。运行 `python3 replay.py` 启动回放服务，默认监听 `127.0.0.1:8765`。访问 `/streams` 查看资料名称，`/streams/名称` 读取相应资料，`/timeline?through=60` 读取截至演练时刻 60 收到的事件。也可直接读取 `data/` 中的原始文件。

签名来源的核对使用 OpenSSL 3。

## 退出协调与演练入口

`python3 -m logout_coord` 在 `127.0.0.1:8766` 启动本地联邦退出协调服务。页面 `/` 是值班台视图：哪些应用仍未确认、各终端当前与上一会话、每个应用会话属于哪次退出操作，并可在应用恢复连接后补投退出请求。

- 身份只按 `(provider, idp_session)` 归并，应用会话只按 `(app, app_session)` 归并，邮箱不参与。`idp-a/L01` 与 `idp-b/L01` 是两个人、两台设备上的两次登录。
- 公共终端退出按本次联邦会话进行：该会话下所有项目的应用会话立即停用，其他终端的独立会话不受影响。终端上之后的新登录有独立标识，迟到回执仍按操作号归到先前的退出。
- 退出一经发出，原会话不能再打开应用。应用离线或未回执时只显示“未确认”，不会被写成已结束；连接恢复后先补投退出，再等待应用回执。
- 机构全局停用是另一种操作，只能由该身份提供方签发，作用于该方为这名人员建立的全部会话。
- 退出请求与回执都核对发送端与 Ed25519 原始字节签名；回执可重复投送，已核清的会话不会回退。

常用入口：

```
GET  /api/state                         完整演练状态
GET  /api/pending                       未确认的退出操作
GET  /api/pending/summary               按应用汇总的未确认会话
GET  /api/operations?request=Lout-7     单次退出操作
GET  /api/access?provider=idp-a&session=L01
GET  /api/visibility?provider=idp-a&subject=p61&app=samples&session=L02
POST /api/logout        {"provider","session","request", 可选签名}
POST /api/global-logout {"provider","subject","request", 必须签名}
POST /api/receipt       {"app","request","app_sessions", 必须由该应用签名}
POST /api/deliveries    {"request","app"}   补投未确认的退出
POST /api/reset                             回到初始演练状态
```

默认要求终端签名；本地演练中要扮演终端时加 `--allow-unsigned-drill`。`--through 45` 可停在某一演练时刻。签名消息接受 `public_key`、`signature`（base64）与可选 `raw`（base64 的原始消息字节）；未提供 `raw` 时按紧凑键序重构载荷字节。

## 资料约定

当前演练使用身份提供方标准化后的本地消息，事件体已经从受控的隔离演练端导出。应用标识与提供方标识来自 applications 和 providers，不从邮箱中推断。登录的 idp_session 只在同一 provider 下唯一，app_session 只在相应应用下唯一。login_samples 是初始登录事实。公共终端上的下一次登录与上一次具有独立标识。
timeline 中 return 指应用连接恢复。receipt 里的 request 是该次退出操作号，app_sessions 是应用已核清的会话，不含未确认会话。proofs 中各业务端 public key 是演练信任材料。登录、关闭请求和回执类型的演练消息由相应发送端独立签发，文件格式为原始 JSON 字节和 Ed25519 二进制签名。
