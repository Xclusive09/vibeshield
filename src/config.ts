import "dotenv/config";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import type { VibeshieldConfig } from "./types/index.js";

const VIBESHIELD_DIR = ".vibeshield";
const DATA_DIR = "data";

export function getVibeshieldDir(targetPath: string): string {
  return join(targetPath, VIBESHIELD_DIR);
}

export function getProjectDir(targetPath: string, projectId: string): string {
  const dir = join(getVibeshieldDir(targetPath), DATA_DIR, projectId);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  return dir;
}

export function generateProjectId(targetPath: string): string {
  return createHash("sha256").update(targetPath).digest("hex").slice(0, 12);
}

export function loadConfig(overrides: Partial<VibeshieldConfig>): VibeshieldConfig {
  const configPath = join(getVibeshieldDir(overrides.targetPath || process.cwd()), "config.json");

  let base: Partial<VibeshieldConfig> = {};
  if (existsSync(configPath)) {
    base = JSON.parse(readFileSync(configPath, "utf-8"));
  }

  const targetPath = overrides.targetPath || process.cwd();

  return {
    projectId: base.projectId || generateProjectId(targetPath),
    targetPath,
    rules: base.rules || ["raw-sql", "missing-validation", "unsafe-eval", "hardcoded-secret"],
    ai: {
      provider: "gemini",
      model: process.env.GEMINI_MODEL || "gemini-2.5-flash",
      triageModel: process.env.GEMINI_TRIAGE_MODEL || "gemini-2.0-flash-lite",
      ...(base.ai || {}),
    },
    concurrency: base.concurrency || parseInt(process.env.VIBESHIELD_CONCURRENCY || "5", 10),
  };
}

export function saveConfig(config: VibeshieldConfig): void {
  const dir = getVibeshieldDir(config.targetPath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  writeFileSync(join(dir, "config.json"), JSON.stringify(config, null, 2));
}

export function readStateFile<T>(projectDir: string, filename: string): T | null {
  const path = join(projectDir, filename);
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, "utf-8")) as T;
}

export function writeStateFile(projectDir: string, filename: string, data: unknown): void {
  if (!existsSync(projectDir)) {
    mkdirSync(projectDir, { recursive: true });
  }
  writeFileSync(join(projectDir, filename), JSON.stringify(data, null, 2));
}

export function ensureGeminiKey(): string {
  const key = process.env.GEMINI_API_KEY;
  if (!key) {
    console.error("Error: GEMINI_API_KEY environment variable is required.");
    console.error("Set it in your .env file or export it before running vibeshield.");
    process.exit(1);
  }
  return key;
}
