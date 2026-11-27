"use client";
import { useEffect, useState } from "react";

type Choice = "light" | "dark" | "system";
const valid = (value: string | null): Choice => value === "light" || value === "dark" ? value : "system";

// Constant trusted bootstrap: applies the shared preference before visible UI.
export const themeBootstrap = `(function(){var t='system';try{t=localStorage.getItem('holon-theme')||'system'}catch(e){}var d=t==='dark'||(t!=='light'&&matchMedia('(prefers-color-scheme: dark)').matches);document.documentElement.dataset.theme=d?'dark':'light';document.documentElement.style.colorScheme=d?'dark':'light'})()`;

export function ThemeChoice() {
  const [choice, setChoice] = useState<Choice | null>(null);
  useEffect(() => {
    try { setChoice(valid(localStorage.getItem("holon-theme"))); } catch { setChoice("system"); }
    const storage = (event: StorageEvent) => { if (event.key === "holon-theme" || event.key === null) setChoice(valid(event.newValue)); };
    window.addEventListener("storage", storage);
    return () => window.removeEventListener("storage", storage);
  }, []);
  useEffect(() => {
    if (choice === null) return; // Preserve the pre-paint bootstrap until preference is read.
    const media = matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const dark = choice === "dark" || (choice === "system" && media.matches);
      document.documentElement.dataset.theme = dark ? "dark" : "light";
      document.documentElement.style.colorScheme = dark ? "dark" : "light";
    };
    apply(); media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [choice]);
  return <label className="appearance">Appearance<select aria-label="Appearance" value={choice ?? "system"} onChange={(event) => {
    const next = valid(event.target.value); setChoice(next);
    try { localStorage.setItem("holon-theme", next); } catch { /* Persist only when storage is available. */ }
  }}><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label>;
}
