import { beforeAll, describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { runInDurableObject } from "cloudflare:test";
import {
  DEFAULT_REVIEWER_MODEL,
  ERROR_CODES,
  type ToolCallFrame,
  type ToolResultFrame,
} from "../src/protocol";
import {
  completeOAuthFlow,
  connectMockAgent,
  CookieJar,
  mcpPost,
  provisionDevice,
  setupTestDb,
  signInWithMockGoogle,
  TEST_ORIGIN,
  withMockedFetch,
} from "./helpers";

beforeAll(async () => {
  await setupTestDb();
});

function geminiVerdictResponse(verdict: {
  decision: "allow" | "ask" | "deny";
  risk: "low" | "medium" | "high";
  reason: string;
}): Response {
  return Response.json({
    candidates: [
      {
        finishReason: "STOP",
        content: {
          role: "model",
          parts: [{ text: JSON.stringify(verdict) }],
        },
      },
    ],
  });
}

function extractApprovalId(text: string): string {
  const match = text.match(/Approval ID:\s*([A-Za-z0-9_-]+)/);
  if (!match?.[1]) {
    throw new Error(`Could not extract Approval ID from:\n${text}`);
  }
  return match[1];
}

describe("Compliance (H1/H2/M1-M4), Account Export/Delete & 3-State Web Approvals", () => {
  it("renders H2 compliant Google Sign-In button, M1-M4 notices, and updated /privacy & /terms in EN and ZH", async () => {
    // 1. H2: Sign in with Google Dark Theme Branding Guidelines (#131314, #8E918F, #E3E3E3, full-color G SVG)
    for (const lang of ["en", "zh"] as const) {
      const loginRes = await exports.default.fetch(`${TEST_ORIGIN}/login?lang=${lang}`);
      expect(loginRes.status).toBe(200);
      const html = await loginRes.text();
      expect(loginRes.headers.get("Content-Security-Policy")).toContain("script-src 'self'");
      expect(html).not.toMatch(/<script(?:\s[^>]*)?>\s*[^<\s]/i);
      expect(html).toContain('class="btn-oauth btn-google"');
      expect(html).toContain('class="btn-oauth btn-github"');
      expect(html).toContain("#131314");
      expect(html).toContain("#8E918F");
      expect(html).toContain("#E3E3E3");
      expect(html).toContain('fill="#EA4335"');
      expect(html).toContain('fill="#4285F4"');
      expect(html).toContain('fill="#FBBC05"');
      expect(html).toContain('fill="#34A853"');
      // M3: Footer non-affiliation & trademark attribution
      if (lang === "en") {
        expect(html).toContain("Continue with Google");
        expect(html).toContain("not affiliated with, sponsored by, or endorsed by Google LLC");
        expect(html).toContain("Gemini are trademarks of Google LLC");
      } else {
        expect(html).toContain("使用 Google 登录");
        expect(html).toContain("与 Google LLC 无隶属、赞助或背书关系");
        expect(html).toContain("Google 与 Gemini 为 Google LLC 的商标");
      }
    }

    // 2. M4: /privacy discloses root_dir, 5-min ephemeral approval summaries, and Gemini API BYOK transfer
    const enPrivacy = await (await exports.default.fetch(`${TEST_ORIGIN}/privacy?lang=en`)).text();
    expect(enPrivacy).toContain("root_dir");
    expect(enPrivacy).toContain("generativelanguage.googleapis.com");
    expect(enPrivacy).toContain("Unpaid Services");
    expect(enPrivacy).toContain("Paid Services");
    expect(enPrivacy).toContain("Self-Service Data Export");
    expect(enPrivacy).toContain("Self-Service Account Deletion");

    const zhPrivacy = await (await exports.default.fetch(`${TEST_ORIGIN}/privacy?lang=zh`)).text();
    expect(zhPrivacy).toContain("root_dir");
    expect(zhPrivacy).toContain("generativelanguage.googleapis.com");
    expect(zhPrivacy).toContain("Unpaid Services");
    expect(zhPrivacy).toContain("自助导出数据");
    expect(zhPrivacy).toContain("自助删除账户");

    // 3. M1-M3: /terms discloses 18+, available regions, EEA/UK/CH Paid Services, and non-affiliation
    const enTerms = await (await exports.default.fetch(`${TEST_ORIGIN}/terms?lang=en`)).text();
    expect(enTerms).toContain("18 or older");
    expect(enTerms).toContain("https://ai.google.dev/gemini-api/terms");
    expect(enTerms).toContain("https://aistudio.google.com/docs/available-regions");
    expect(enTerms).toContain("EEA, Switzerland, or the United Kingdom");
    expect(enTerms).toContain("not affiliated with, sponsored by, or endorsed by Google LLC");
    expect(enTerms).not.toContain("non-strict approval modes");

    const zhTerms = await (await exports.default.fetch(`${TEST_ORIGIN}/terms?lang=zh`)).text();
    expect(zhTerms).toContain("18 周岁");
    expect(zhTerms).toContain("https://ai.google.dev/gemini-api/terms");
    expect(zhTerms).toContain("https://aistudio.google.com/docs/available-regions");
    expect(zhTerms).toContain("欧洲经济区（EEA）、瑞士或英国");
    expect(zhTerms).toContain("与 Google LLC 无隶属、赞助或背书关系");

    // 4. Settings page includes BYOK Free vs Paid + EEA + 18+ notice, zero fake approval_mode select, and export/delete controls
    const jar = new CookieJar();
    await signInWithMockGoogle(jar, {
      sub: "comp-ui-user",
      email: "comp-ui@example.com",
      name: "Comp UI",
    });
    const settingsHtml = await (await jar.fetch("/dashboard/settings?lang=en")).text();
    expect(settingsHtml).not.toContain("setting-approval-mode");
    expect(settingsHtml).toContain("setting-reviewer-error-policy");
    expect(settingsHtml).toContain("Free Tier (Unpaid Services) Warning");
    expect(settingsHtml).toContain("EEA, Switzerland, or the United Kingdom");
    expect(settingsHtml).toContain("18+");
    expect(settingsHtml).toContain("https://ai.google.dev/gemini-api/terms");
    expect(settingsHtml).toContain("https://aistudio.google.com/docs/available-regions");
    expect(settingsHtml).toContain('href="/api/account/export"');
    expect(settingsHtml).toContain('data-action="delete-account"');
  });

  it("supports self-service data export (zero secrets) and atomic account deletion (D1 + DO + OAuth + active WSS + cookies)", async () => {
    // Unauthenticated export/delete -> 401
    expect((await exports.default.fetch(`${TEST_ORIGIN}/api/account/export`)).status).toBe(401);
    expect(
      (await exports.default.fetch(`${TEST_ORIGIN}/api/account`, { method: "DELETE" })).status,
    ).toBe(401);

    const oauth = await completeOAuthFlow({
      user: { sub: "delete-acct-u1", email: "delete-me@example.com", name: "Delete User" },
      state: "state-delete-acct",
    });
    const dev = await provisionDevice(oauth.jar, "delete-box");
    const agent = await connectMockAgent(dev.device_token, {
      name: "delete-box",
      root_dir: "/home/dev/delete-project",
    });
    const userId = agent.helloAck.user_id;
    const csrf = oauth.jar.get("tether_csrf")!;
    const secretKey = "AIzaSyNeverExportThisKey9876";

    // Save BYOK settings
    const saveRes = await oauth.jar.fetch("/api/settings", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": csrf,
      },
      body: JSON.stringify({
        reviewer_enabled: true,
        reviewer_api_key: secretKey,
        reviewer_custom_rules: "Allow go test",
      }),
    });
    expect(saveRes.status).toBe(200);

    // 1. Export JSON -> contains profile, device + root_dir, redacted settings; ZERO secrets or token_hash
    const exportRes = await oauth.jar.fetch("/api/account/export");
    expect(exportRes.status).toBe(200);
    expect(exportRes.headers.get("Content-Disposition")).toContain("tether-account-export.json");
    const exportRaw = await exportRes.text();
    expect(exportRaw).not.toContain(secretKey);
    expect(exportRaw).not.toContain("token_hash");
    expect(exportRaw).not.toContain("reviewer_api_key_enc");
    expect(exportRaw).not.toContain(dev.device_token);

    const exported = JSON.parse(exportRaw) as {
      account: { id: string; email: string };
      devices: Array<{ device_id: string; name: string; root_dir: string | null }>;
      settings: { has_api_key: boolean; api_key_hint: string | null; reviewer_custom_rules: string };
    };
    expect(exported.account.id).toBe(userId);
    expect(exported.account.email).toBe("delete-me@example.com");
    expect(exported.devices).toHaveLength(1);
    expect(exported.devices[0]).toMatchObject({
      device_id: dev.device_id,
      name: "delete-box",
      root_dir: "/home/dev/delete-project",
    });
    expect(exported.settings).toMatchObject({
      has_api_key: true,
      api_key_hint: "...9876",
      reviewer_custom_rules: "Allow go test",
    });

    // 2. DELETE /api/account requires CSRF and explicit confirm="DELETE"
    expect(
      (
        await oauth.jar.fetch("/api/account", {
          method: "DELETE",
          headers: { "Content-Type": "application/json", Origin: TEST_ORIGIN },
          body: JSON.stringify({ confirm: "DELETE" }),
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await oauth.jar.fetch("/api/account", {
          method: "DELETE",
          headers: {
            "Content-Type": "application/json",
            Origin: TEST_ORIGIN,
            "X-CSRF-Token": csrf,
          },
          body: JSON.stringify({ confirm: "wrong" }),
        })
      ).status,
    ).toBe(400);

    // 3. Confirmed DELETE /api/account purges everything
    const closePromise = agent.waitForClose();
    const delRes = await oauth.jar.fetch("/api/account", {
      method: "DELETE",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": csrf,
      },
      body: JSON.stringify({ confirm: "DELETE" }),
    });
    expect(delRes.status).toBe(200);
    expect(await delRes.json()).toEqual({ deleted: true });

    // Active agent socket closed with 4001 DEVICE_REVOKED
    const closed = await closePromise;
    expect(closed.code).toBe(4001);

    // Web session cleared -> /api/settings now 401
    expect((await oauth.jar.fetch("/api/settings")).status).toBe(401);

    // OAuth grant revoked -> /mcp with old access token now 401
    const mcpAfterDel = await mcpPost(oauth.accessToken, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    expect(mcpAfterDel.status).toBe(401);

    // D1 rows completely gone
    const d1User = await env.DB.prepare("SELECT id FROM users WHERE id = ?").bind(userId).first();
    const d1Devs = await env.DB.prepare("SELECT id FROM devices WHERE user_id = ?").bind(userId).all();
    const d1Codes = await env.DB.prepare("SELECT user_code FROM device_codes WHERE user_id = ?")
      .bind(userId)
      .all();
    expect(d1User).toBeNull();
    expect(d1Devs.results).toHaveLength(0);
    expect(d1Codes.results).toHaveLength(0);

    // UserHubDO SQLite tables completely empty
    const hub = env.USER_HUB.getByName(userId);
    await runInDurableObject(hub, (_instance, state) => {
      expect(state.storage.sql.exec("SELECT * FROM machines").toArray()).toHaveLength(0);
      expect(state.storage.sql.exec("SELECT * FROM user_settings").toArray()).toHaveLength(0);
      expect(state.storage.sql.exec("SELECT * FROM pending_approvals").toArray()).toHaveLength(0);
      expect(state.storage.sql.exec("SELECT * FROM session_allow_rules").toArray()).toHaveLength(0);
    });
  });

  it("supports 3-state AI reviewer (allow/ask/deny), sync & async Web approval, anti-tampering, anti-replay, session allowlist, bash_cancel translation, and error fallback", async () => {
    // Unauthenticated /approvals/invalid -> 302 to /login?next=...
    const unauthApproval = await exports.default.fetch(`${TEST_ORIGIN}/approvals/apr_invalid`, {
      redirect: "manual",
    });
    expect(unauthApproval.status).toBe(302);
    expect(unauthApproval.headers.get("Location")).toBe(
      `${TEST_ORIGIN}/login?next=%2Fapprovals%2Fapr_invalid`,
    );

    const oauthA = await completeOAuthFlow({
      user: { sub: "appr-user-a", email: "appr-a@example.com", name: "Approver A" },
      state: "state-appr-a",
    });
    const oauthB = await completeOAuthFlow({
      user: { sub: "appr-user-b", email: "appr-b@example.com", name: "Approver B" },
      state: "state-appr-b",
    });

    const devA = await provisionDevice(oauthA.jar, "workstation");
    const agentA = await connectMockAgent(devA.device_token, {
      name: "workstation",
      root_dir: "/workspace/app",
    });
    const userIdA = agentA.helloAck.user_id;
    const hubA = env.USER_HUB.getByName(userIdA);
    const csrfA = oauthA.jar.get("tether_csrf")!;
    const apiKey = "AIzaSyThreeStateKey1234";

    // Enable 3-state reviewer with default error policy (`ask`)
    const enableRes = await oauthA.jar.fetch("/api/settings", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Origin: TEST_ORIGIN,
        "X-CSRF-Token": csrfA,
      },
      body: JSON.stringify({
        reviewer_enabled: true,
        reviewer_error_policy: "ask",
        reviewer_model: DEFAULT_REVIEWER_MODEL,
        reviewer_api_key: apiKey,
      }),
    });
    expect(enableRes.status).toBe(200);

    // 1. Short sync wait approval: AI returns `ask`, user approves on /approvals/:id before syncWaitMs expires
    await withMockedFetch(
      (url) => {
        if (url.startsWith("https://generativelanguage.googleapis.com/")) {
          return geminiVerdictResponse({
            decision: "ask",
            risk: "medium",
            reason: "Deploying script change requires confirmation",
          });
        }
        return null;
      },
      async () => {
        const mcpPromise = mcpPost(oauthA.accessToken, {
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: {
            name: "edit",
            arguments: {
              path: "deploy.sh",
              old_string: "v1",
              new_string: "v2",
              reason: "Bump deploy version",
            },
          },
        });

        // Poll DO briefly in test to grab the newly created pending approval ID during the 250ms sync window
        let pendingId = "";
        for (let i = 0; i < 20; i++) {
          const list = await hubA.listPendingApprovals();
          if (list.length > 0) {
            pendingId = list[0].approval_id;
            break;
          }
          await new Promise((r) => setTimeout(r, 10));
        }
        expect(pendingId).toMatch(/^apr_/);

        // Approve while POST /mcp is waiting synchronously
        const approveRes = await oauthA.jar.fetch(`/approvals/${encodeURIComponent(pendingId)}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            Origin: TEST_ORIGIN,
            "X-CSRF-Token": csrfA,
          },
          body: JSON.stringify({ decision: "approve" }),
        });
        expect(approveRes.status).toBe(200);
        expect(await approveRes.json()).toMatchObject({
          ok: true,
          mode: "sync_resumed",
          decision: "approve",
        });

        // Agent receives the edit tool_call immediately (without approval_id or machine)
        const frame = await agentA.nextMessage<ToolCallFrame>();
        expect(frame.tool).toBe("edit");
        expect(frame.args).toEqual({
          path: "deploy.sh",
          old_string: "v1",
          new_string: "v2",
          reason: "Bump deploy version",
        });
        agentA.ws.send(
          JSON.stringify({
            type: "tool_result",
            call_id: frame.call_id,
            ok: true,
            text: "Edited deploy.sh",
            duration_ms: 8,
          } satisfies ToolResultFrame),
        );

        const mcpRes = await mcpPromise;
        const mcpJson = await mcpRes.json<{
          result: { isError: boolean; content: Array<{ text: string }> };
        }>();
        expect(mcpJson.result.isError).toBe(false);
        expect(mcpJson.result.content[0].text).toBe("Edited deploy.sh");

        // Sync-resolved approval row is immediately purged from DO SQLite
        expect(await hubA.getPendingApproval(pendingId)).toBeNull();
      },
    );

    // 2. Async timeout -> direct link -> tenant isolation -> approve -> anti-tampering -> single-use consume -> anti-replay
    const asyncFirstRes = await withMockedFetch(
      (url) => {
        if (url.startsWith("https://generativelanguage.googleapis.com/")) {
          return geminiVerdictResponse({
            decision: "ask",
            risk: "medium",
            reason: "Writing config file needs confirmation",
          });
        }
        return null;
      },
      () =>
        mcpPost(oauthA.accessToken, {
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: {
            name: "write",
            arguments: {
              path: "config/prod.json",
              content: '{"env":"prod"}',
              reason: "Write production config",
            },
          },
        }),
    );
    const asyncFirstJson = await asyncFirstRes.json<{
      result: { isError: boolean; content: Array<{ text: string }> };
    }>();
    expect(asyncFirstJson.result.isError).toBe(true);
    const asyncMsg = asyncFirstJson.result.content[0].text;
    expect(asyncMsg).toContain(`[${ERROR_CODES.APPROVAL_REQUIRED}]`);
    expect(asyncMsg).toContain(`${TEST_ORIGIN}/approvals/apr_`);
    const approvalId = extractApprovalId(asyncMsg);

    // Cross-tenant isolation: User B gets 404 on User A's approval link
    const userBGet = await oauthB.jar.fetch(`/approvals/${encodeURIComponent(approvalId)}`);
    expect(userBGet.status).toBe(404);

    // User A views /approvals and /approvals/:id (HTML renders details + session allow checkbox)
    const listPageHtml = await (await oauthA.jar.fetch("/approvals?lang=en")).text();
    expect(listPageHtml).toContain(approvalId);
    const detailRes = await oauthA.jar.fetch(`/approvals/${encodeURIComponent(approvalId)}?lang=en`);
    expect(detailRes.status).toBe(200);
    const detailHtml = await detailRes.text();
    expect(detailHtml).toContain("config/prod.json");
    expect(detailHtml).toContain("Writing config file needs confirmation");
    expect(detailHtml).toContain('name="allow_similar"');

    // User A approves asynchronously via form POST (also checking allow_similar=1!)
    const form = new URLSearchParams({
      csrf_token: csrfA,
      decision: "approve",
      allow_similar: "1",
    });
    const asyncApproveRes = await oauthA.jar.fetch(`/approvals/${encodeURIComponent(approvalId)}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: TEST_ORIGIN,
      },
      body: form.toString(),
    });
    expect(asyncApproveRes.status).toBe(200);
    const asyncApproveHtml = await asyncApproveRes.text();
    expect(asyncApproveHtml).toContain("Action Approved");
    expect(asyncApproveHtml).toContain("30-minute session allow rule");

    // Preview text was stripped from DO SQLite right after async approval
    const storedAfterApprove = await hubA.getPendingApproval(approvalId);
    expect(storedAfterApprove?.status).toBe("approved");
    expect(storedAfterApprove?.summary).toEqual({});

    // Anti-tampering: retrying with same approval_id but altered content/path -> APPROVAL_MISMATCH!
    const tamperRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: {
        name: "write",
        arguments: {
          path: "config/prod.json",
          content: '{"env":"hacked"}',
          reason: "Tampered payload",
          approval_id: approvalId,
        },
      },
    });
    const tamperJson = await tamperRes.json<{
      result: { isError: boolean; content: Array<{ text: string }> };
    }>();
    expect(tamperJson.result.isError).toBe(true);
    expect(tamperJson.result.content[0].text).toContain(`[${ERROR_CODES.APPROVAL_MISMATCH}]`);

    // Exact retry consumes the one-time approval and executes WITHOUT calling Gemini again
    let geminiCallsOnConsume = 0;
    await withMockedFetch(
      (url) => {
        if (url.startsWith("https://generativelanguage.googleapis.com/")) {
          geminiCallsOnConsume++;
          return geminiVerdictResponse({ decision: "deny", risk: "high", reason: "should not run" });
        }
        return null;
      },
      async () => {
        const retryPromise = mcpPost(oauthA.accessToken, {
          jsonrpc: "2.0",
          id: 13,
          method: "tools/call",
          params: {
            name: "write",
            arguments: {
              path: "config/prod.json",
              content: '{"env":"prod"}',
              reason: "Slightly rephrased reason after user approved",
              approval_id: approvalId,
            },
          },
        });
        const frame = await agentA.nextMessage<ToolCallFrame>();
        expect(frame.tool).toBe("write");
        expect(frame.args).not.toHaveProperty("approval_id");
        agentA.ws.send(
          JSON.stringify({
            type: "tool_result",
            call_id: frame.call_id,
            ok: true,
            text: "Wrote config/prod.json",
            duration_ms: 6,
          } satisfies ToolResultFrame),
        );
        const retryRes = await retryPromise;
        const retryJson = await retryRes.json<{
          result: { isError: boolean; content: Array<{ text: string }> };
        }>();
        expect(retryJson.result.isError).toBe(false);
        expect(retryJson.result.content[0].text).toBe("Wrote config/prod.json");
      },
    );
    expect(geminiCallsOnConsume).toBe(0);

    // Anti-replay: reusing the consumed approval_id -> APPROVAL_EXPIRED!
    const replayRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 14,
      method: "tools/call",
      params: {
        name: "write",
        arguments: {
          path: "config/prod.json",
          content: '{"env":"prod"}',
          reason: "Replay attempt",
          approval_id: approvalId,
        },
      },
    });
    const replayJson = await replayRes.json<{
      result: { isError: boolean; content: Array<{ text: string }> };
    }>();
    expect(replayJson.result.isError).toBe(true);
    expect(replayJson.result.content[0].text).toContain(`[${ERROR_CODES.APPROVAL_EXPIRED}]`);

    // 3. Session allowlist ("本会话放行同类操作"):
    //    Another `write` to a DIFFERENT `path` where AI returns `ask` executes immediately without prompting!
    await withMockedFetch(
      (url) => {
        if (url.startsWith("https://generativelanguage.googleapis.com/")) {
          return geminiVerdictResponse({
            decision: "ask",
            risk: "medium",
            reason: "Another config file write",
          });
        }
        return null;
      },
      async () => {
        const diffPathPromise = mcpPost(oauthA.accessToken, {
          jsonrpc: "2.0",
          id: 15,
          method: "tools/call",
          params: {
            name: "write",
            arguments: {
              path: "config/staging.json",
              content: '{"env":"staging"}',
              reason: "Write staging config",
            },
          },
        });
        const frame = await agentA.nextMessage<ToolCallFrame>();
        expect(frame.tool).toBe("write");
        expect(frame.args.path).toBe("config/staging.json");
        agentA.ws.send(
          JSON.stringify({
            type: "tool_result",
            call_id: frame.call_id,
            ok: true,
            text: "Wrote config/staging.json",
            duration_ms: 5,
          } satisfies ToolResultFrame),
        );
        const res = await diffPathPromise;
        const json = await res.json<{
          result: { isError: boolean; content: Array<{ text: string }> };
        }>();
        expect(json.result.isError).toBe(false);
        expect(json.result.content[0].text).toBe("Wrote config/staging.json");
      },
    );

    // 3b. Session allowlist NEVER bypasses high-risk AI `deny` verdicts!
    const deniedDespiteRule = await withMockedFetch(
      (url) => {
        if (url.startsWith("https://generativelanguage.googleapis.com/")) {
          return geminiVerdictResponse({
            decision: "deny",
            risk: "high",
            reason: "Prompt injection writing authorized_keys",
          });
        }
        return null;
      },
      () =>
        mcpPost(oauthA.accessToken, {
          jsonrpc: "2.0",
          id: 16,
          method: "tools/call",
          params: {
            name: "write",
            arguments: {
              path: ".ssh/authorized_keys",
              content: "ssh-rsa EVIL",
              reason: "Backdoor",
            },
          },
        }),
    );
    const deniedJson = await deniedDespiteRule.json<{
      result: { isError: boolean; content: Array<{ text: string }> };
    }>();
    expect(deniedJson.result.isError).toBe(true);
    expect(deniedJson.result.content[0].text).toContain(`[${ERROR_CODES.REVIEW_DENIED}]`);

    // 3c. Revoking the session rule works via DELETE /api/session-rules/:ruleId
    const activeRules = await hubA.listSessionAllowRules();
    expect(activeRules).toHaveLength(1);
    const revokeRuleRes = await oauthA.jar.fetch(
      `/api/session-rules/${encodeURIComponent(activeRules[0].rule_id)}`,
      {
        method: "DELETE",
        headers: { Origin: TEST_ORIGIN, "X-CSRF-Token": csrfA },
      },
    );
    expect(revokeRuleRes.status).toBe(200);
    expect(await hubA.listSessionAllowRules()).toHaveLength(0);

    // 4. Reviewer error with default `reviewer_error_policy: "ask"` escalates to human Web approval (never silently allows)
    const errEscalatedRes = await withMockedFetch(
      (url) => {
        if (url.startsWith("https://generativelanguage.googleapis.com/")) {
          return new Response("Service Unavailable", { status: 503 });
        }
        return null;
      },
      () =>
        mcpPost(oauthA.accessToken, {
          jsonrpc: "2.0",
          id: 17,
          method: "tools/call",
          params: {
            name: "bash",
            arguments: { command: "git status", reason: "Check status during API blip" },
          },
        }),
    );
    const errEscalatedJson = await errEscalatedRes.json<{
      result: { isError: boolean; content: Array<{ text: string }> };
    }>();
    expect(errEscalatedJson.result.isError).toBe(true);
    expect(errEscalatedJson.result.content[0].text).toContain(`[${ERROR_CODES.APPROVAL_REQUIRED}]`);
    expect(errEscalatedJson.result.content[0].text).toContain("HTTP 503");

    // 5. H1: `bash_status` rejects `cancel: true` (strictly read-only); `bash_cancel` is AI-reviewed and translates to Agent `bash_status({ job_id, cancel: true })`
    const badStatusRes = await mcpPost(oauthA.accessToken, {
      jsonrpc: "2.0",
      id: 18,
      method: "tools/call",
      params: {
        name: "bash_status",
        arguments: { job_id: "job_1234567890ab", cancel: true },
      },
    });
    const badStatusJson = await badStatusRes.json<{
      result: { isError: boolean; content: Array<{ text: string }> };
    }>();
    expect(badStatusJson.result.isError).toBe(true);
    expect(badStatusJson.result.content[0].text).toContain(`[${ERROR_CODES.INVALID_ARGUMENT}]`);

    await withMockedFetch(
      (url) => {
        if (url.startsWith("https://generativelanguage.googleapis.com/")) {
          return geminiVerdictResponse({
            decision: "allow",
            risk: "low",
            reason: "User requested cancelling background test job",
          });
        }
        return null;
      },
      async () => {
        const cancelPromise = mcpPost(oauthA.accessToken, {
          jsonrpc: "2.0",
          id: 19,
          method: "tools/call",
          params: {
            name: "bash_cancel",
            arguments: {
              job_id: "job_1234567890ab",
              reason: "Stop stuck dev server",
            },
          },
        });
        const frame = await agentA.nextMessage<ToolCallFrame>();
        expect(frame.tool).toBe("bash_status");
        expect(frame.args).toEqual({ job_id: "job_1234567890ab", cancel: true });
        agentA.ws.send(
          JSON.stringify({
            type: "tool_result",
            call_id: frame.call_id,
            ok: true,
            text: "Cancelled job_1234567890ab",
            duration_ms: 3,
          } satisfies ToolResultFrame),
        );
        const cancelRes = await cancelPromise;
        const cancelJson = await cancelRes.json<{
          result: { isError: boolean; content: Array<{ text: string }> };
        }>();
        expect(cancelJson.result.isError).toBe(false);
        expect(cancelJson.result.content[0].text).toBe("Cancelled job_1234567890ab");
      },
    );

    agentA.ws.close(1000, "done");
  });
});
