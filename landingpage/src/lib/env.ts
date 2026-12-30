// Baked in at BUILD time (Vite statically replaces `import.meta.env.VITE_*` during
// `vite build`), unlike the UI container's API_URL, which `_docker/ui/entrypoint.sh` reads at
// CONTAINER START. Changing it means rebuilding the landing image, not just restarting it.
//
// There is deliberately no app URL here (#19): every customer runs their own deployment at their
// own address, so a single "sign in" link would point most of them at the wrong place. Every
// call to action on this page is a mail to us instead.
export const SALES_EMAIL = import.meta.env.VITE_SALES_EMAIL ?? "hello@srassociates.co";

export function mailto(subject: string): string {
  return `mailto:${SALES_EMAIL}?subject=${encodeURIComponent(subject)}`;
}
