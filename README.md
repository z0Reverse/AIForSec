# 🛡️ Security Audit Skills Portfolio

> 个人安全技能库与日常工作审计笔记。专注于应用安全、代码审计与移动端逆向分析。


---

## 简介
本仓库/文档用于记录和沉淀个人在**日常安全审计**工作中的技能体系、方法论及实战经验。主要覆盖传统 Web 应用（基于 Java 生态）的白盒代码审计，以及 Android 移动端应用的组件安全与逆向分析。

---

## 核心技能

### 1. JavaWeb 代码审计
专注于 Java 生态下的 Web 应用安全评估，能够从源码层面挖掘深层次的安全漏洞。

- **漏洞挖掘**：
  - **注入类**：SQL 注入（MyBatis `#{}` 与 `${}`、JDBC 拼接）、命令注入、表达式注入（SpEL、OGNL、EL）。
  - **反序列化**：Java 原生反序列化、Fastjson/Jackson 漏洞、Shiro 反序列化等。
  - **逻辑漏洞**：越权访问（水平/垂直越权）、身份认证绕过、支付逻辑缺陷、并发漏洞。
  - **文件操作**：任意文件上传、任意文件读取/下载、ZipSlip 解压漏洞。
  - **SSRF/XSS**：服务端请求伪造、跨站脚本攻击（存储型/反射型/DOM型）。
- **框架与中间件**：
  - Spring / Spring Boot / Spring Cloud 常见安全配置与漏洞（如 Actuator 未授权）。
  - Struts2、ThinkPHP (Java版) 等 MVC 框架历史漏洞分析。
  - Tomcat、WebLogic、JBoss 等中间件配置审计。
- **审计方法**：
  - **正向审计**：从 Controller 入口向下跟踪数据流（Source to Sink）。
  - **逆向审计**：基于危险函数（如 `Runtime.exec`、`Statement.execute`）反向推导触发路径。
  - **组件安全**：基于 Maven/Gradle 依赖分析（SCA），排查存在已知 CVE 的第三方组件。

### 2. Android 组件逆向分析
专注于 Android 应用的静态与动态分析，重点评估四大组件及 IPC（进程间通信）的安全性。

- **静态分析**：
  - APK 结构解析（Dex、Manifest、Resources）。
  - 反编译与代码还原（Smali 代码阅读、Java 伪代码生成）。
  - 权限与组件暴露分析（Exported 属性、Intent Filter 配置）。
- **组件安全审计**：
  - **Activity**：越权访问、界面劫持、敏感信息泄露。
  - **Service**：后台服务劫持、权限提升。
  - **Broadcast Receiver**：广播注入、伪造广播、敏感信息拦截。
  - **Content Provider**：数据泄露、SQL 注入、路径穿越。
  - **WebView**：`addJavascriptInterface` 远程代码执行、任意 URL 加载。


## 免责声明
> ⚠️ **Note:** 本仓库中的所有技能、笔记及代码仅用于**合法的授权安全测试**与**企业内部安全审计**。请勿将相关技术用于任何未经授权的非法攻击行为。使用者需自行承担因滥用技术而产生的一切法律责任。
