---
name: setup
description: Help a user link or troubleshoot their own Windows PC when setting up Private Desktop.
---

On the Windows PC, direct the owner to the [Windows setup guide](https://desktop.invalid/). Have them open Private Desktop, select ChatGPT → Link account, sign in and check the account before allowing access. Closing Private Desktop keeps a visible console window open so ChatGPT stays connected; close the console or press Ctrl+C to disconnect.

Connect the same Private Desktop identity through ChatGPT's plugin settings on web, iPhone, Android, or Windows. No phone software or tunnel credentials are needed. Single-PC accounts work automatically without specifying a computer ID; multi-PC accounts use `list_computers` and pass `computer` when ambiguous.

File, shell, and browser tools follow the PC's local `settings.json` and approval mode (Review mode by default). When a tool returns `review_required`, immediately call `review_device_call` with `id=callId` (or `get_tool_result` with the same `id` if unavailable) and wait for the user's decision in ChatGPT. Never ask for passwords, codes, or tokens.

When the user requests a connection check, list their computers. If empty, check the signed-in account. If offline, ask them to wake the PC, check its network and reopen Private Desktop. Never silently substitute another PC. To stop access, select the account in ChatGPT and choose Revoke. See [support](https://desktop.invalid/support).
