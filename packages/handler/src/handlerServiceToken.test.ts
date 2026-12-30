/**
 * ServiceToken handler: a server may present, in X-Llng-Token, an encrypted
 * "time:session_id:vhost1:vhost2..." instead of the user's cookie.
 */

import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import express from "express";
import fs from "fs";
import ini from "ini";
import os from "os";
import path from "path";
import request from "supertest";
import { init, run, shutdown } from "./index";

const dataDir = path.join(__dirname, "__testData__");

const VHOST = "test1.example.com";
const OTHER_VHOST = "test2.example.com";
// In the configuration, but not in nodeVhosts
const UNLISTED_VHOST = "test3.example.com";
const SESSION_ID = "dwhosession";
const PORTAL_REDIRECT = /^http:\/\/auth\.example\.com\/\?url=/;

let app: express.Express;
let handler: Awaited<ReturnType<typeof init>>;
let tmpDir: string;

beforeAll(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "llng-handler-st-test-"));

  const iniConf = ini.parse(
    fs.readFileSync(path.join(dataDir, "lemonldap-ng.ini"), "utf-8"),
  );
  iniConf.configuration.dirName = tmpDir;
  iniConf["node-handler"].nodeVhosts = `${VHOST}, ${OTHER_VHOST}`;
  const iniFile = path.join(tmpDir, "lemonldap-ng.ini");
  fs.writeFileSync(iniFile, ini.stringify(iniConf));

  const sessionsDir = path.join(tmpDir, "sessions");
  fs.writeFileSync(
    path.join(tmpDir, "lmConf-1.json"),
    fs
      .readFileSync(path.join(dataDir, "conf-1.json"), "utf-8")
      .replace(/__SESSIONDIR__/g, sessionsDir),
  );

  fs.mkdirSync(sessionsDir);
  const session = JSON.parse(
    fs.readFileSync(path.join(dataDir, "session.json"), "utf-8"),
  );
  const now = Math.round(Date.now() / 1000);
  session._utime = now;
  session._lastAuthnUTime = now;
  fs.writeFileSync(path.join(sessionsDir, SESSION_ID), JSON.stringify(session));

  handler = await init({
    type: "ServiceToken",
    configStorage: { confFile: iniFile },
  });

  app = express();
  app.use(run);
  app.get("/headers", (req: express.Request, res: express.Response) => {
    res.status(200).json(req.headers);
  });
  app.get("/deny", (_req: express.Request, res: express.Response) => {
    res.status(200).send("Should never be displayed!");
  });
});

afterAll(async () => {
  await shutdown();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

let warnSpy: ReturnType<typeof vi.spyOn>;
let errorSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  warnSpy = vi.spyOn(handler.userLogger, "warn");
  errorSpy = vi.spyOn(handler.userLogger, "error");
});

afterEach(() => {
  vi.restoreAllMocks();
});

const withCookie = (uri: string, host: string = VHOST) =>
  request(app)
    .get(uri)
    .set("Host", host)
    .set("Cookie", `lemonldap=${SESSION_ID}`);

const withToken = (token: string, uri = "/headers", host: string = VHOST) =>
  request(app).get(uri).set("Host", host).set("X-Llng-Token", token);

/** A token issued `age` seconds ago */
const makeToken = (age: number, ...fields: string[]): string =>
  handler.tsv.cipher.encrypt(
    [Math.trunc(Date.now() / 1000) - age, ...fields].join(":"),
  );

describe("ServiceToken: cookie", () => {
  it("still accepts the user's cookie, exports headers and hides it", async () => {
    const res = await withCookie("/headers");
    expect(res.status).toBe(200);
    expect(res.body["Auth-User"]).toBe("dwho");
    expect(res.body.cookie).toBe("");
  });

  it("redirects a request with neither cookie nor token", async () => {
    const res = await request(app).get("/headers").set("Host", VHOST);
    expect(res.status).toBe(302);
    expect(res.headers.location).toMatch(PORTAL_REDIRECT);
  });
});

describe("ServiceToken: token", () => {
  it("accepts a valid token", async () => {
    const res = await withToken(makeToken(0, SESSION_ID, VHOST));
    expect(res.status).toBe(200);
    expect(res.body["Auth-User"]).toBe("dwho");
  });

  it("accepts a token on each virtual host it lists", async () => {
    const token = makeToken(0, SESSION_ID, VHOST, OTHER_VHOST);
    expect((await withToken(token)).status).toBe(200);
    expect((await withToken(token, "/headers", OTHER_VHOST)).status).toBe(200);
  });

  it("applies the location rules to a valid token", async () => {
    const res = await withToken(makeToken(0, SESSION_ID, VHOST), "/deny");
    expect(res.status).toBe(403);
  });

  it("refuses a token that is not encrypted", async () => {
    const now = Math.trunc(Date.now() / 1000);
    const res = await withToken(`${now}:${SESSION_ID}:${VHOST}`);
    expect(res.status).toBe(302);
    expect(res.headers.location).toMatch(PORTAL_REDIRECT);
    expect(errorSpy).toHaveBeenCalledWith("Invalid token");
  });

  it("refuses a token without virtual host", async () => {
    const res = await withToken(makeToken(0, SESSION_ID));
    expect(res.status).toBe(302);
    expect(errorSpy).toHaveBeenCalledWith("Bad service token");
  });

  it.each([
    ["expired", 35],
    ["issued in the future", -60],
  ])("refuses a token %s", async (_name, age) => {
    const res = await withToken(makeToken(age, SESSION_ID, VHOST));
    expect(res.status).toBe(302);
    expect(res.headers.location).toMatch(PORTAL_REDIRECT);
    expect(warnSpy).toHaveBeenCalledWith("Expired service token");
  });

  it("refuses a token issued for another virtual host", async () => {
    const res = await withToken(makeToken(0, SESSION_ID, OTHER_VHOST));
    expect(res.status).toBe(302);
    expect(warnSpy).toHaveBeenCalledWith(`${VHOST} not authorizated in token`);
  });

  it("does not fall back to the cookie when the token is refused", async () => {
    const res = await withCookie("/headers").set("X-Llng-Token", "bad");
    expect(res.status).toBe(302);
  });
});

describe("grant() without a usable rule", () => {
  it("answers 503 for a virtual host that is not configured", async () => {
    expect((await withCookie("/headers", UNLISTED_VHOST)).status).toBe(503);
  });

  it.each(["constructor", "__proto__"])(
    "never lets through the virtual host %s",
    async (host) => {
      const res = await withCookie("/headers", host);
      expect(res.status).toBeGreaterThanOrEqual(400);
    },
  );

  it("answers 503 when a matching rule has no condition", async () => {
    const conditions = handler.tsv.locationCondition[VHOST];
    handler.tsv.locationCondition[VHOST] = [];
    try {
      expect((await withCookie("/deny")).status).toBe(503);
      expect(errorSpy).toHaveBeenCalledWith(
        expect.stringContaining(`Invalid location condition for ${VHOST}`),
      );
    } finally {
      handler.tsv.locationCondition[VHOST] = conditions;
    }
  });
});
