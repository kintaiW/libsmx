#!/usr/bin/env python3
# =============================================================================
# libsmx 审计报告邮件发送器（仅标准库）
# =============================================================================
# 由 .github/workflows/security-audit.yml 调用，也可本地手动验证：
#
#   SMTP_HOST=smtp.example.com SMTP_USER=... SMTP_PASSWORD=... \
#   AUDIT_MAIL_TO=you@example.com \
#   python scripts/send_audit_mail.py audit-report.txt --status fail
#
# 设计要点：
#   1. 不引入第三方 action / pip 依赖，SMTP 凭据只经环境变量传入
#   2. 邮件未配置时不阻断审计（配置 secrets 是仓库侧动作，不是代码缺陷）
#   3. 邮件发送失败只告警，不掩盖 cargo audit 本身的成败判定
# =============================================================================
"""Send a cargo audit report by email using only the Python standard library."""

from __future__ import annotations

import argparse
import os
import smtplib
import ssl
import sys
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

MAX_REPORT_CHARS = 20_000


def env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Send a cargo audit report by email.")
    parser.add_argument("report", help="path to the cargo audit output file")
    parser.add_argument("--status", choices=("pass", "fail"), required=True)
    args = parser.parse_args()

    host = env("SMTP_HOST")
    user = env("SMTP_USER")
    password = env("SMTP_PASSWORD")
    recipients = [a.strip() for a in env("AUDIT_MAIL_TO").split(",") if a.strip()]
    sender = env("AUDIT_MAIL_FROM", user)

    try:
        port = int(env("SMTP_PORT", "587"))
    except ValueError:
        print("::error::SMTP_PORT 必须是整数")
        return 2

    security = env("SMTP_SECURITY", "starttls").lower()
    if security not in ("starttls", "ssl", "none"):
        print("::error::SMTP_SECURITY 只能是 starttls / ssl / none")
        return 2

    force = env("AUDIT_FORCE_MAIL").lower() in ("1", "true", "yes")
    if args.status == "pass" and not force and env("AUDIT_MAIL_ON_SUCCESS", "1") != "1":
        print("审计通过且 AUDIT_MAIL_ON_SUCCESS=0，跳过邮件。")
        return 0

    missing = []
    if not host:
        missing.append("SMTP_HOST")
    if not recipients:
        missing.append("AUDIT_MAIL_TO")
    if security != "none" and not user:
        missing.append("SMTP_USER")
    if security != "none" and not password:
        missing.append("SMTP_PASSWORD")
    if security == "none" and not sender:
        missing.append("AUDIT_MAIL_FROM")
    if missing:
        # Reason: 未配置 secrets 是仓库初始状态，不能让审计任务因此失败。
        #         结果仍会写入 Actions 运行摘要与 artifact。
        print("::warning::邮件未配置，跳过发送；缺少环境变量: " + ", ".join(missing))
        return 0

    report_path = Path(args.report)
    try:
        report = report_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"::error::无法读取审计报告 {report_path}: {exc}")
        return 2

    if len(report) > 20_000:
        report = report[:20_000] + "\n\n… 报告过长已截断；完整内容见 GitHub Actions 运行页。"

    repo = env("GITHUB_REPOSITORY", "local")
    run_id = env("GITHUB_RUN_ID")
    server = env("GITHUB_SERVER_URL", "https://github.com")
    ref = env("GITHUB_REF_NAME", "")
    event = env("GITHUB_EVENT_NAME", "")
    run_url = f"{server}/{repo}/actions/runs/{run_id}" if run_id else "(本地运行，无运行链接)"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    status_text = "发现需处置项" if args.status == "fail" else "通过"
    subject = f"[依赖安全审计] {status_text} - {repo} - {now[:10]}"

    body = f"""libsmx 依赖安全审计（cargo audit）

状态: {status_text}
仓库: {repo}
分支: {ref or '(未知)'}
触发: {event or 'local'}
时间: {now}
运行: {run_url}
"""
    if args.status == "fail":
        body += """
处置响应建议:
  1. 打开运行链接，定位受影响的 crate 与 RUSTSEC 编号
  2. 在 Cargo.lock 中确认实际解析到的版本
  3. 升级到已修复版本；无法升级时记录缓解措施并评估影响面
  4. 本地执行 cargo test 与 cargo audit 复核，确认后关闭本次告警
"""
    body += "\n----- cargo audit 输出 -----\n" + report + "\n"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    try:
        if security == "ssl":
            with smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=30) as smtp:
                smtp.login(user, password)
                smtp.send_message(msg)
        elif security == "starttls":
            with smtplib.SMTP(host, port, timeout=30) as smtp:
                smtp.starttls(context=ssl.create_default_context())
                smtp.login(user, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=30) as smtp:
                if user and password:
                    smtp.login(user, password)
                smtp.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        # Reason: 邮件故障不能掩盖审计结论，工作流仍按 cargo audit 退出码判成败。
        print(f"::warning::邮件发送失败: {exc}")
        return 0

    print(f"审计邮件已发送 -> {', '.join(recipients)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
