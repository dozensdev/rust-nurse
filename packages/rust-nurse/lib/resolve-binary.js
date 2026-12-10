"use strict";

const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const https = require("node:https");
const { execFileSync, spawnSync } = require("node:child_process");

const pkg = require("../package.json");

const TARGET_MAP = {
  "linux:x64": { target: "x86_64-unknown-linux-gnu", ext: "tar.gz", bin: "rust-nurse" },
  "linux:arm64": { target: "aarch64-unknown-linux-gnu", ext: "tar.gz", bin: "rust-nurse" },
  "darwin:x64": { target: "x86_64-apple-darwin", ext: "tar.gz", bin: "rust-nurse" },
  "darwin:arm64": { target: "aarch64-apple-darwin", ext: "tar.gz", bin: "rust-nurse" },
  "win32:x64": { target: "x86_64-pc-windows-msvc", ext: "zip", bin: "rust-nurse.exe" },
};

function getTargetSpec() {
  const key = `${process.platform}:${process.arch}`;
  const spec = TARGET_MAP[key];
  if (!spec) {
    throw new Error(
      `Unsupported platform ${process.platform}/${process.arch}. Install via Cargo instead: cargo install rust-nurse`
    );
  }
  return spec;
}

function getCacheDir(version, target) {
  const base =
    process.platform === "win32"
      ? process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local")
      : process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");
  return path.join(base, "rust-nurse", `v${version}`, target);
}

function findOnPath(binName) {
  const probe = spawnSync(binName, ["--version"], {
    stdio: "ignore",
    windowsHide: true,
  });
  return !probe.error && probe.status === 0 ? binName : null;
}

function getRepoSlug() {
  const repo = process.env.RUST_NURSE_REPO || pkg.rustNurse?.repo || "";
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo) || repo.startsWith("OWNER/")) {
    return null;
  }
  return repo;
}

function downloadFile(url, destPath, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      { headers: { "User-Agent": `rust-nurse-npm/${pkg.version}` } },
      (res) => {
        if (
          res.statusCode &&
          res.statusCode >= 300 &&
          res.statusCode < 400 &&
          res.headers.location
        ) {
          res.resume();
          if (redirectsLeft <= 0) {
            reject(new Error("Too many redirects while downloading rust-nurse binary."));
            return;
          }
          const nextUrl = new URL(res.headers.location, url).toString();
          downloadFile(nextUrl, destPath, redirectsLeft - 1).then(resolve, reject);
          return;
        }

        if (res.statusCode !== 200) {
          res.resume();
          reject(new Error(`Download failed with HTTP ${res.statusCode} for ${url}`));
          return;
        }

        const file = fs.createWriteStream(destPath);
        res.pipe(file);
        file.on("finish", () => file.close(resolve));
        file.on("error", (err) => {
          fs.rmSync(destPath, { force: true });
          reject(err);
        });
      }
    );
    req.on("error", reject);
  });
}

function extractArchive(archivePath, destDir, ext) {
  if (ext === "tar.gz") {
    execFileSync("tar", ["-xzf", archivePath, "-C", destDir], { stdio: "pipe" });
    return;
  }
  if (ext === "zip") {
    if (process.platform === "win32") {
      execFileSync(
        "powershell",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`,
        ],
        { stdio: "pipe", windowsHide: true }
      );
    } else {
      execFileSync("unzip", ["-o", archivePath, "-d", destDir], { stdio: "pipe" });
    }
    return;
  }
  throw new Error(`Unsupported archive format: ${ext}`);
}

async function ensureBinary() {
  if (process.env.RUST_NURSE_BIN) {
    return process.env.RUST_NURSE_BIN;
  }

  const spec = getTargetSpec();
  const bundled = path.join(__dirname, "..", "bin", "native", spec.target, spec.bin);
  if (fs.existsSync(bundled)) {
    return bundled;
  }

  const cacheDir = getCacheDir(pkg.version, spec.target);
  const cachedBin = path.join(cacheDir, spec.bin);
  if (fs.existsSync(cachedBin)) {
    return cachedBin;
  }

  const pathBin = findOnPath(spec.bin);
  if (pathBin) {
    return pathBin;
  }

  const repo = getRepoSlug();
  if (!repo) {
    throw new Error(
      [
        "rust-nurse binary not found locally, and package.json rustNurse.repo is not configured.",
        "Install with Cargo: cargo install --path crates/cli",
        "Or set RUST_NURSE_BIN=/path/to/rust-nurse (or RUST_NURSE_REPO=owner/repo).",
      ].join("\n")
    );
  }

  const archiveName = `rust-nurse-v${pkg.version}-${spec.target}.${spec.ext}`;
  const url = `https://github.com/${repo}/releases/download/v${pkg.version}/${archiveName}`;

  fs.mkdirSync(cacheDir, { recursive: true });
  const archivePath = path.join(cacheDir, archiveName);

  process.stderr.write(`Downloading rust-nurse v${pkg.version} (${spec.target})...\n`);
  try {
    await downloadFile(url, archivePath);
    extractArchive(archivePath, cacheDir, spec.ext);
    if (!fs.existsSync(cachedBin)) {
      throw new Error(`Extracted archive did not contain ${spec.bin}`);
    }
    if (process.platform !== "win32") {
      fs.chmodSync(cachedBin, 0o755);
    }
    return cachedBin;
  } finally {
    fs.rmSync(archivePath, { force: true });
  }
}

module.exports = { ensureBinary, getTargetSpec };
