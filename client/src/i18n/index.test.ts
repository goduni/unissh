import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { locale } from "@tauri-apps/plugin-os";

vi.mock("@tauri-apps/plugin-os", () => ({ locale: vi.fn() }));

beforeEach(() => {
  vi.resetModules();
  vi.mocked(locale).mockReset();
  const storage = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
  });
  vi.stubGlobal("navigator", { language: "en-US" });
  vi.stubGlobal("document", { documentElement: { lang: "" } });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

it("restores a manual choice on restart without querying the OS", async () => {
  (await import("./index")).setLang("ru");
  expect(localStorage.getItem("unissh.lang")).toBe("ru");
  vi.resetModules();
  const app = await import("./index");
  await app.refineLangFromSystem();
  expect(app.currentLang()).toBe("ru");
  expect(document.documentElement.lang).toBe("ru");
  expect(locale).not.toHaveBeenCalled();
});

it.each([true, false])("honors a click during detection (storage available: %s)", async (available) => {
  if (!available) vi.stubGlobal("localStorage", undefined);
  const app = await import("./index");
  let resolve!: (value: string) => void;
  vi.mocked(locale).mockReturnValue(new Promise((done) => { resolve = done; }));
  const pending = app.refineLangFromSystem();
  app.setLang("en"); // explicitly confirm the initial guess
  resolve("ru-RU");
  await pending;
  expect(app.currentLang()).toBe("en");
  expect(document.documentElement.lang).toBe("en");
});

it.each([null, "", "fr-FR"])("keeps the browser language for OS locale %s", async (value) => {
  vi.stubGlobal("navigator", { language: "ru-RU" });
  vi.mocked(locale).mockResolvedValue(value);
  const app = await import("./index");
  await app.refineLangFromSystem();
  expect(app.currentLang()).toBe("ru");
  app.setLang("en");
  expect(app.currentLang()).toBe("en");
});

it("refines supported locales without saving an automatic preference", async () => {
  vi.mocked(locale).mockResolvedValue("RU_ru");
  const app = await import("./index");
  await app.refineLangFromSystem();
  expect(app.currentLang()).toBe("ru");
  expect(localStorage.getItem("unissh.lang")).toBeNull();
});
