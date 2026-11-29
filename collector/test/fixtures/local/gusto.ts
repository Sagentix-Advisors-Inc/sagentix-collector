// Fixtures for the gusto source, shared by test/gusto.test.ts and the end-to-end run (test/e2e.test.ts). Written by
// hand from the employee and termination schemas in Gusto's App Integrations reference (read 2026-11-26). Each employee
// carries the personal fields Gusto sends by default (names, personal email, birth date), so a test can show none of
// them reaches a result.
import type { OptionValue } from "../../../src/types.ts";
import type { Routes } from "../../rest_fakes.ts";
import { res } from "../../rest_fakes.ts";
import { q } from "./hris.ts";

export const GUSTO = "https://api.gusto.com";
export const COMPANY = "7b1d3f0e-2a4c-4e8b-9f61-0c5d2e8a9b10";
export const EMPLOYEES = `/v1/companies/${COMPANY}/employees`;
export const ok = (b: unknown, h: Record<string, string> = {}) => res(200, b, h);

const personal = (first: string) => ({ first_name: first, last_name: "Example", email: `${first.toLowerCase()}.home@personal.example`, date_of_birth: "1980-04-02", has_ssn: true, ssn: "" });

/** A CEO, a June hire with both custom fields, and two leavers: Fay (last day 2026-09-30, removed from Okta in time)
 *  and Hal (2024, whose termination comes only from the terminations endpoint). */
export const current = () => [
  { uuid: "emp-1", ...personal("Dana"), work_email: "dana@acme.example", terminated: false, onboarded: true, onboarding_status: "onboarding_completed",
    manager_uuid: null, jobs: [{ uuid: "job-1", title: "CEO", hire_date: "2019-01-07", primary: true }], terminations: [] },
  { uuid: "emp-2", ...personal("Eli"), work_email: "eli@acme.example", terminated: false, onboarded: true, onboarding_status: "onboarding_completed",
    manager_uuid: "emp-1", hired_at: "2026-06-01", jobs: [{ uuid: "job-2", title: "Engineer", hire_date: "2026-06-01", primary: true }], terminations: [],
    custom_fields: [{ id: "cf-1", name: "Code of conduct signed", type: "date", value: "2026-06-02" }, { id: "cf-2", name: "Background check", type: "date", value: "2026-05-25" }] },
];
export const terminated = () => [
  { uuid: "emp-3", ...personal("Fay"), work_email: "fay@acme.example", terminated: true, onboarded: true, onboarding_status: "onboarding_completed",
    manager_uuid: "emp-1", jobs: [{ title: "Analyst", hire_date: "2021-03-01" }], terminations: [{ uuid: "t-3", effective_date: "2026-09-30", active: true, run_termination_payroll: false }] },
  { uuid: "emp-5", ...personal("Hal"), work_email: "hal@acme.example", terminated: true, onboarded: true, onboarding_status: "onboarding_completed",
    manager_uuid: "emp-1", jobs: [{ title: "Ops", hire_date: "2018-03-01" }] },
];

export function gustoRoutes(over: { current?: unknown[]; terminated?: unknown[]; extra?: Routes } = {}): Routes {
  return {
    [EMPLOYEES]: (url) => ok(q(url).get("terminated") === "true" ? over.terminated ?? terminated() : over.current ?? current()),
    "/v1/employees/emp-5/terminations": ok([{ uuid: "t-5", employee_uuid: "emp-5", effective_date: "2024-02-01", active: true, cancelable: false }]),
    "/v1/token_info": ok({ scope: "employees:read employments:read", resource: { type: "Company", uuid: COMPANY }, resource_owner: { type: "CompanyAdmin", uuid: "adm-1" } }),
    ...(over.extra ?? {}),
  };
}

export const GOPTS: Record<string, OptionValue> = { "gusto-company": COMPANY, "gusto-idp": "okta", "gusto-ack-field": "Code of conduct signed",
  "gusto-background-field": "Background check" };
export const GUSTO_TOKEN = "gusto-token-0123456789";
