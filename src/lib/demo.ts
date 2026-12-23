import { invoke } from "@tauri-apps/api/core";
import { t } from "../i18n";

export interface DemoServer {
  alias: string;
  host_name: string;
  user: string;
  port: number;
  last_login: string;
  warnings: string[];
}

export interface DemoKey {
  fingerprint: string;
  owner: string;
  device: string;
  placements: number;
}

export interface DemoDataset {
  servers: DemoServer[];
  keys: DemoKey[];
}

/** Демонстрационный набор, когда приложение запущено вне Tauri. */
export const fallbackDataset: DemoDataset = {
  servers: [
    {
      alias: "home-pc",
      host_name: "192.0.2.10",
      user: "alex",
      port: 22,
      last_login: "2026-12-18T21:40:00Z",
      get warnings() { return [t("demo.rootWarning"), t("demo.laptopKeyWarning")]; },
    },
    {
      alias: "vps",
      host_name: "198.51.100.20",
      user: "alex",
      port: 2222,
      last_login: "2026-12-17T08:12:00Z",
      get warnings() { return [t("demo.guestKeyWarning")]; },
    },
  ],
  keys: [
    {
      fingerprint: "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk",
      get owner() { return t("demo.owner"); },
      get device() { return t("demo.device"); },
      placements: 2,
    },
  ],
};

export interface LoadResult {
  dataset: DemoDataset;
  /** Признак того, что данные получены из встроенного набора. */
  usedFallback: boolean;
}

/** Загружает демонстрационный набор данных. */
export async function loadDemoDataset(): Promise<LoadResult> {
  try {
    const dataset = await invoke<DemoDataset>("demo_dataset");
    return {
      dataset: {
        servers: dataset.servers.map(server => ({
          ...server, warnings: fallbackDataset.servers.find(item => item.alias === server.alias)?.warnings ?? server.warnings,
        })),
        keys: dataset.keys.map(key => {
          const example = fallbackDataset.keys.find(item => item.fingerprint === key.fingerprint);
          return example ? { ...key, owner: example.owner, device: example.device } : key;
        }),
      },
      usedFallback: false,
    };
  } catch {
    return { dataset: fallbackDataset, usedFallback: true };
  }
}
