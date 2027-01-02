import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { setLang } from "@/i18n";
import { en } from "@/i18n/locales/en";
import { ru } from "@/i18n/locales/ru";
import { ThemeProvider } from "@/theme/ThemeProvider";
import { EmergencyKit, Onboarding } from "./Entry";

it.each(["en", "ru"] as const)("keeps both local gates and returning paths in %s", (lang) => {
  setLang(lang);
  const { onboarding: copy, serverCloud } = lang === "en" ? en : ru;
  const setup = renderToStaticMarkup(<ThemeProvider><Onboarding onCreated={() => {}} /></ThemeProvider>);
  expect(setup.match(/type="password"/g)).toHaveLength(2);
  expect(setup).toContain(copy.haveAccount);
  expect(setup).toContain(serverCloud.identityCta);
  expect(setup).toContain(copy.connectDevice);
  expect(setup).toContain(copy.step.instance);
  expect(Object.keys(copy.step)).toHaveLength(2);
  const kit = renderToStaticMarkup(
    <ThemeProvider><EmergencyKit secretKey="dummy" outcome="failed" onDone={() => {}} /></ThemeProvider>,
  );
  expect(kit).toContain(copy.write.failed);
  expect(kit).toContain(copy.kitSaved);
  expect(kit).toMatch(new RegExp('<button[^>]*disabled[^>]*>[^]*?' + copy.goToInstance));
  expect(kit).toContain(copy.step.emergencyKit);
  expect(copy.kitFileBody).toContain(copy.singleShowNotice);
});
