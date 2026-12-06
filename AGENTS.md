# 江苏中舜内部登录页

这是一个新仓库。发布时网址名用 zhongshun-yard。不要改成 jiangsuzhongshun、zhongshun-login 或 zhongshun-neibu。

密码只放在环境变量 STAFF_PASSWORD。不要把密码写进任何文件。未配置 STAFF_PASSWORD 时，登录接口拒绝所有请求。

登录页需要手机号、密码、记住账号密码、自动登录。退出登录只关闭自动登录，保留已记住的账号密码。

<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

<!-- BEGIN:nextjs-agent-upgrade -->

## Next.js upgrade reminders

Upgrade reminders emitted by this project's installed Next.js CLI during `next dev` or `next build` are part of the `experimental.agentUpgrade` workflow. Follow these reminders' instructions while respecting user instructions declining upgrades.

<!-- END:nextjs-agent-upgrade -->
