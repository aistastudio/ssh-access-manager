import { ArrowRight, KeyRound, Search, Monitor, Server, ShieldCheck } from "lucide-react";
import { t } from "../i18n";

export function FirstRun({
  connect,
  create,
  find,
  demo,
}: {
  connect: () => void;
  create: () => void;
  find: () => void;
  demo: () => void;
}) {
  return (
    <section className="welcome">
      <div className="welcome-image" aria-hidden="true">
        <Monitor size={56} strokeWidth={1.4} />
        <i />
        <span>
          <ShieldCheck size={26} />
        </span>
        <i />
        <Server size={52} strokeWidth={1.4} />
      </div>
      <h1>{t("firstRun.title")}</h1>
      <p>{t("firstRun.hint")}</p>
      <button className="btn primary" onClick={connect}>
        {t("firstRun.connect")}
        <ArrowRight size={17} />
      </button>
      <div className="options">
        <button onClick={create}>
          <KeyRound />
          <span>
            <b>{t("firstRun.createKey")}</b>
            <small>{t("firstRun.createKeyHint")}</small>
          </span>
        </button>
        <button onClick={find}>
          <Search />
          <span>
            <b>{t("firstRun.findKeys")}</b>
            <small>{t("firstRun.findKeysHint")}</small>
          </span>
        </button>
      </div>
      <button className="link" onClick={demo}>
        {t("home.example")} <ArrowRight size={14} />
      </button>
    </section>
  );
}
