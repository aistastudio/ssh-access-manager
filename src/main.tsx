import React from "react";
import ReactDOM from "react-dom/client";
import { AppGate } from "./components/AppGate";
import App from "./App";
import { initializeTheme } from "./lib/theme";
import { getLanguage, initializeLanguage, subscribeLanguage, t } from "./i18n";
import "./styles.css";
import "./servers.css";

initializeTheme();
initializeLanguage();

const container = document.getElementById("root");
if (!container) {
  throw new Error(t("language.rootMissing"));
}

// Render fresh labels without remounting forms or live SSH terminals.
function Root() {
  React.useSyncExternalStore(subscribeLanguage, getLanguage);
  return <AppGate><App /></AppGate>;
}

ReactDOM.createRoot(container).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>,
);
