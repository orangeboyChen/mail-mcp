import { mkdir } from "node:fs/promises";
import { compile } from "sass";

const out = new URL("../../internal/admin/assets/", import.meta.url).pathname;
await mkdir(out, { recursive: true });
const build = await Bun.build({
  entrypoints: [new URL("./src/app.ts", import.meta.url).pathname],
  target: "browser",
  outdir: out,
  minify: true,
});
if (!build.success) throw new AggregateError(build.logs, "Admin frontend build failed");
await Bun.write(out + "index.html", Bun.file(new URL("./src/index.html", import.meta.url)));
const css = compile(new URL("./src/styles.scss", import.meta.url).pathname, { style: "compressed" });
await Bun.write(out + "styles.css", css.css);
