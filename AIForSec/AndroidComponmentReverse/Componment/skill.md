# Skill：Android 组件暴露面安全审计（jadx-mcp 版）

> 适用场景：对 APK 的四大组件（Activity / Service / Receiver / Provider）及其衍生链路（WebView、AIDL）做暴露面审计与漏洞验证。
> 报告语言：中文。

---

## 0. 工具约定（重要）

- **唯一逆向工具：CodeBuddy 已配置的 `jadx-mcp`，直接使用，不自行搭建/映射 MCP。**
- **不使用 IDA**（native 层暂不关注）。
- 常用 jadx-mcp 工具与用途：

| 工具 | 用途 |
|------|------|
| `get_android_manifest` | 拿 Manifest，确定导出组件与 intent-filter |
| `get_main_activity_class` / `get_main_application_classes_names` | 确定入口与主包类清单 |
| `search_classes_by_keyword` | 全局关键字搜（WebView、addJavascriptInterface、onBind、transact 等） |
| `get_class_source` | 看具体类实现 |
| `get_methods_of_class` / `get_method_by_name` | 类方法枚举与定点查看 |
| `get_xrefs_to_class` / `get_xrefs_to_method` / `get_xrefs_to_field` | 反查调用点（可达性/链路分析核心） |
| `get_strings` | 字符串常量（deeplink、action、路由 key） |
| `get_smali_of_class` | 源码被混淆/插桩看不清时兜底 |
| `get_resource_file` / `get_all_resource_file_names` | XML 布局、assets 路由表等 |

---

## 1. 审计总流程

```
Step1 Manifest 组件矩阵 → Step2 导出组件入参审计
   → Step3 WebView 链路可控审计（重点）
   → Step4 Service 远程绑定 / AIDL 审计（重点）
   → Step5 PoC 构造与验证 → Step6 报告
```

---

## 2. Step1：Manifest 组件矩阵

从 `get_android_manifest` 提取，输出矩阵表（组件 | 类型 | exported | intent-filter/权限 | 备注）：

- 所有 `exported="true"` 或含 `intent-filter`（隐式导出）的组件；
- deeplink：`<data android:scheme=...>`（scheme://host/路径），注意 `BROWSABLE`（浏览器可直达）；
- 自定义 permission 及 `protectionLevel`（`normal`/`signature`）；
- `android:grantUriPermissions`、`pathPattern`（Provider 攻击面）；
- 壳/加固特征：Application 类、缺失真实组件时换 jadx 附带的 Manifest 或查 smali。

## 3. Step2：导出组件入参审计

对每个导出组件，用 `get_class_source` 检查 `onCreate/onNewIntent/onReceive/onHandleIntent`：

1. 取哪些外部输入：`getData()`、`getIntent().getStringExtra/getSerializableExtra`、`getExtras`；
2. 输入流向：是否进入路由（JumpUtils/ARouter/EventBus）、WebView、SQL、文件路径、命令、Intent 重放（`startActivity(intent.getParcelableExtra(...))`）、PendingIntent、序列化对象实例化；
3. 是否存在校验：白名单、签名校验、`getCallingActivity`/`isTrusted` 等；校验是否可绕过（URL 编码、前缀 `startsWith`、大小写、`../`）。

经典命中模式：
- deeplink 参数未校验直通 `WebView.loadUrl`（见 §4 链路案例）；
- 导出 Activity 接收 Intent 转发（Intent 重定向劫持）；
- 导出 Provider 未校验 → SQL 注入 / 任意文件读写；
- 导出 Receiver 参数直传 `Runtime.exec` / `ClassLoader`。

---

## 4. Step3（重点新增）：WebView 链路可控审计

### 4.1 核心思想：WebView 组件不必导出，只要「可达」即算攻击面

典型可控链路模型（本 skill 的重点检查项）：

```
外部攻击者
   │ deeplink / Intent / extras
   ▼
组件 B（exported，入口承接外部参数）
   │ 内部路由（JumpUtils.jumpByType / ARouter / 事件总线 / startActivity 转发）
   ▼
组件 A（不导出，但承载 WebView）
   │ loadUrl(攻击者可控 URL)
   ▼
WebView 上注册的 JSBridge（@JavascriptInterface）
   → 暴露敏感接口：token / 用户信息 / 原生能力（文件、命令、支付）
```

即使 A、WebView 均 `exported="false"`，只要 B 可从外部触达且参数直达 A 的 WebView，链路即成立。

### 4.2 操作步骤

1. **定位 WebView 承载组件**：`search_classes_by_keyword` 搜
   `addJavascriptInterface`、`@JavascriptInterface`、`setJavaScriptEnabled`、`loadUrl`、`WebViewClient`、`WebChromeClient`；
   记录每个宿主类及其注册的桥名（如 `"TZKJSBridge"`）与桥方法集。

2. **逐个桥方法评估**：`get_class_source` 看接口类，
   - 高危 action：回传 token/cookie/用户信息、文件读写、`Runtime.exec`/`ProcessBuilder`、反射/类加载、intent 构造并 `startActivity`、下载安装；
   - 低危：纯 UI 操作。

3. **反查可达性（关键，勿跳过）**：对每个 WebView 宿主组件 A，用
   `get_xrefs_to_class(A)` / `get_xrefs_to_method(A.入口方法)` 反向找所有调用方；
   对每个调用方再判断是否 exported 或是否本身可被导出组件触达，直到回溯到 Manifest 中 exported 的入口。产出「可达链」列表：
   `导出组件B(参数点) → 路由函数(过滤点) → 非导出组件A(WebView+JSBridge)`。

4. **逐跳判定可控性**：检查链路上每个字符串处理点——
   - 参数是否被重写/拼接/URL 编码后透传；
   - 过滤是否可绕过：`startsWith("http")` 但未锁域、`URLDecoder.decode` 后才比较、大小写、二次编码、`@`/`#`/`?` 截断域名；
   - WebView 配置放大项：`setAllowFileAccess(true)`、`setAllowUniversalAccessFromFileURLs`、`setMixedContentMode(0)`、`setWebContentsDebuggingEnabled(true)`、Cookie 注入（`setCookie(domain(url), "token=...")` —— 域名取自外部输入即任意域 token 外带）、`shouldOverrideUrlLoading` 无过滤。

5. **链路可控判定标准（满足即报）**：从外部 Intent 到 `loadUrl()` 的每一跳中，攻击者可控字符串未被有效校验（或校验可绕过），且 WebView 上存在敏感 JSBridge / Cookie 注入 / file 域访问。

### 4.3 已验证案例（范式参照）

TCL 智家 Pro（`com.tcl.tclzjpro`）：`FirstActivity`(exported, `tclzj://page`) 解析 `typeValue/objectValue` 无校验 → LiveEventBus → `JumpUtils.jumpByType` 判定 `startsWith("http")` 即放行 → 不导出的 `BrowserJsActivity` 加载任意 URL → `TZKJSBridge` 的 `getTzjToken`/`getUserInfo` 明文回传 token 与账户信息，且 token 被注入任意域名 Cookie。见同目录《漏洞报告-FirstActivity-DeepLink-Token外带.md》。

---

## 5. Step4（重点新增）：Service 远程绑定 / AIDL 审计

### 5.1 目标模型

```
恶意 App ──bindService──▶ 导出 Service C（跨进程远程绑定）
                            │ onBind() 返回 Stub
                            ▼
                     AIDL 接口方法（参数攻击者完全可控）
                            │ 无参数校验 / 无 callingUid 校验
                            ▼
              危险 sink：Runtime.exec / 文件路径拼接 / 反射加载 /
              SQL / Intent 构造 / 返回敏感数据
```

### 5.2 操作步骤

1. **定位绑定型 Service**：Manifest 中 exported 的 `<service>`（尤其带 `intent-filter` action 或被 `bindService` 语义暴露的）；`search_classes_by_keyword` 搜 `onBind`、`extends Service`、`Stub.asInterface`、`onTransact`、`Messenger`。

2. **枚举 AIDL 接口面**：`get_class_source` 看 `Service.onBind()` 返回的 `Binder`/`Stub` 子类；重点读生成的 `Stub.onTransact()` 与 `Stub.Proxy.xxx()`，列出每个 `transaction` 对应的方法签名与参数类型。

3. **逐方法审计**：
   - **参数校验**：路径是否可穿越（`../`、绝对路径）、命令/URL 是否白名单、className 是否可加载任意类、int/String 参数是否直达 SQL/命令；
   - **调用方校验**：`onTransact` 是否检查 `Binder.getCallingUid()/getCallingPid()`、`checkCallingPermission`、`enforceCallingPermission`；只校验包名时注意同签名/克隆包绕过；
   - **返回值**：是否回传 token、文件内容、内部路径等敏感数据；
   - **双向面**：服务端回调客户端传入的 binder（`asInterface(callback)`）时，客户端可伪造回调服务端逻辑；`Messenger` 的 `Message.what/obj` 同样按参数可控审。

4. **PoC 构造（RCE 范式）**：
   1. 从 jadx 源码还原 `.aidl`（同包名、同方法签名；或直接把反编译出的 Stub/Proxy 接口类复制进 PoC 工程，保持包名一致）；
   2. PoC 中 `bindService(new Intent().setComponent(new ComponentName("目标包","目标Service")), conn, BIND_AUTO_CREATE)`；
   3. `onServiceConnected` 中 `Stub.asInterface(binder)` 得到代理；
   4. 调用目标方法传入恶意参数（例：方法内部存在 `Runtime.getRuntime().exec(cmd)` / `new File(baseDir, fileName)` 无校验 → 传 `id` 命令或 `../../` 路径）；
   5. 通过返回值 / `adb logcat` / 文件系统变化验证执行结果。

5. **判洞标准**：Service 可被外部绑定（无 signature 级权限保护）+ 存在攻击者可控参数直达危险 sink + 无调用方身份校验。

### 5.3 另记

- 导出 Service 的 `onStartCommand` 同样按 §3 入参审计；
- `ACCESSIBILITY_SERVICE`、系统级 service 不在本 skill 范围。

---

## 6. Step5：PoC 与验证

- deeplink：浏览器/`adb shell am start -a android.intent.action.VIEW -d "<uri>"`；
- 显式组件：`adb shell am start -n pkg/cls --es k v`；
- 绑定/AIDL：自写最小 PoC App（见 §5.2），`adb logcat` 留证据；
- WebView 链路：攻击页托管后走 deeplink 全链触发，抓外带请求作为证据；
- 证据要求：Manifest 片段、关键代码截图/摘录、PoC 代码、触发日志。

## 7. 产物目录与报告命名（强制）

测试开始时，在**使用本 skill 的项目空间根目录**下新建以**目标应用包名**命名的文件夹，本次测试的全部产物统一存放于此：

```
<项目空间根目录>/
└── com.example.target/                 # 文件夹名 = 应用包名
    ├── com.example.target_1.2.3_report.md   # 报告：包名_版本号_report.md
    ├── poc/                            # PoC 脚本、PoC App 工程、攻击页 html
    ├── evidence/                       # 截图、logcat 日志、抓包/外带请求记录、Manifest 片段
    └── work/                           # 中间产物（笔记、类清单、调用链草稿）
```

规则：
1. **目录**：包名文件夹在任务开始即创建（审计早期从 Manifest 拿到包名后立即建），后续所有脚本、PoC、证据、中间产物一律写入该目录，不得散落在项目空间根目录；
2. **报告命名**：`<应用包名>_<版本号>_report.md`，版本号取 Manifest 的 `android:versionName`（如 `com.tcl.tclzjpro_3.8.0_report.md`）；versionName 为空或取不到时用 `unknown` 占位并在报告中注明；
3. 同一包名重复测试时复用已有文件夹，报告覆盖前先确认；如需区分轮次，可在版本号后追加日期（`_20261106`）；
4. 报告内引用的 PoC 与证据用相对路径指向同目录下 `poc/`、`evidence/` 文件。

## 8. Step6：报告规范

按目录内《漏洞报告-FirstActivity-DeepLink-Token外带.md》的模板输出：
概述 → 完整调用链（逐跳标注可控点/过滤点）→ 代码证据 → PoC → 危害 → 修复建议 → 类清单。
链路类漏洞（WebView/AIDL）必须给出完整跳转链，不得只报入口组件。
