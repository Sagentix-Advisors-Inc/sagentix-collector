// Paged reads the newer AWS checks share (services.ts, databases.ts, org.ts, environments.ts): every page of a list, or
// why it could not be read. MAX_PAGES bounds a list that never ends; a list cut there says so (`whole: false`).

import { arr, isObj, str } from "../shared-cloud.ts";
import { awsWhy, jsonReq, queryReq, type Aws, type AwsError, errorOf } from "./api.ts";
import { deep, kidText, kids, path, type XNode } from "./xml.ts";

export const MAX_PAGES = 100;

export type Obj = Record<string, unknown>;
export type Read<T> = { items: T[]; whole: boolean } | { error: string; code: string };

const refused = (e: AwsError, why: string) => ({ error: why, code: e.code });

/** Every page of a JSON-protocol list call. `token` names the request and the reply field (they differ in some APIs). */
export async function jsonList(aws: Aws, service: string, region: string, action: string, key: string, payload: Obj,
  token: { send: string; get?: string } = { send: "NextToken" }): Promise<Read<unknown>> {
  const items: unknown[] = [];
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.json(jsonReq(service, region, action, { ...payload, ...(next ? { [token.send]: next } : {}) }));
    if (!r.ok) return refused(errorOf(r.r), awsWhy(r.r));
    items.push(...arr(r.o[key]));
    next = str(r.o[token.get ?? token.send]) || undefined;
    if (!next) return { items, whole: true };
  }
  return { items, whole: false };
}

/** Only the objects of a list read. */
export const objs = (r: { items: unknown[] }): Obj[] => r.items.filter(isObj);

/** Every page of a query-protocol list call: `<Action>Result/<list>/<tag>`, paged with `send` and `get`. */
export async function queryList(aws: Aws, service: string, region: string, action: string, version: string, list: string, tag: string,
  params: Record<string, string> = {}, token: { send: string; get: string } = { send: "Marker", get: "Marker" }): Promise<Read<XNode>> {
  const items: XNode[] = [];
  let next: string | undefined;
  for (let p = 0; p < MAX_PAGES; p++) {
    const r = await aws.xml(queryReq(service, region, action, version, { ...params, ...(next ? { [token.send]: next } : {}) }));
    if (!r.ok) return refused(errorOf(r.r), awsWhy(r.r));
    const res = deep(r.x, `${action}Result`);
    items.push(...kids(path(res, list), tag));
    next = kidText(res, token.get) || undefined;
    if (!next) return { items, whole: true };
  }
  return { items, whole: false };
}
