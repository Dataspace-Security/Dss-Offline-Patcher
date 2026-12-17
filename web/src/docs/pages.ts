// The console's documentation pages (Docs area), built into the console so
// they work inside an isolated network. Order = the Docs sidebar.
import overview from "./overview.md?raw";
import acquisition from "./acquisition.md?raw";
import server from "./server.md?raw";
import consoleAddress from "./console-address.md?raw";
import endpoints from "./endpoints.md?raw";
import verification from "./verification.md?raw";
import upgrades from "./upgrades.md?raw";
import antivirus from "./antivirus.md?raw";
import security from "./security.md?raw";
import operations from "./operations.md?raw";
import releases from "./releases.md?raw";
import notBuilt from "./not-built.md?raw";

export type DocPage = { slug: string; title: string; md: string };

export const DOC_PAGES: DocPage[] = [
  { slug: "", title: "Overview", md: overview },
  { slug: "acquisition", title: "Getting updates", md: acquisition },
  { slug: "server", title: "Server and deployments", md: server },
  { slug: "console-address", title: "The console's address and certificate", md: consoleAddress },
  { slug: "endpoints", title: "Endpoints and the agent", md: endpoints },
  { slug: "verification", title: "Verification, end to end", md: verification },
  { slug: "upgrades", title: "Upgrading DSS Patcher", md: upgrades },
  { slug: "antivirus", title: "Antivirus and code signing", md: antivirus },
  { slug: "security", title: "Security, audit and compliance", md: security },
  { slug: "operations", title: "Running the server", md: operations },
  { slug: "releases", title: "Release history", md: releases },
  { slug: "not-built", title: "What is not built", md: notBuilt },
];
