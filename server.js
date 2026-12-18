const express = require("express");
const cors = require("cors");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const jwksRsa = require("jwks-rsa");
const { OAuth2Client } = require("google-auth-library");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret-in-production";

const GOOGLE_CLIENT_ID =
  process.env.GOOGLE_CLIENT_ID ||
  "706461365242-bc7fhoc8io3d638d1s0j3n0ph2o74s7a.apps.googleusercontent.com";
const MICROSOFT_CLIENT_ID =
  process.env.MICROSOFT_CLIENT_ID || "YOUR_MICROSOFT_CLIENT_ID";

const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

function createMsJwksClient(options) {
  const candidates = [
    jwksRsa,
    jwksRsa && jwksRsa.JwksClient,
    jwksRsa && jwksRsa.default,
    jwksRsa && jwksRsa.default && jwksRsa.default.JwksClient
  ].filter((fn) => typeof fn === "function");

  for (const Candidate of candidates) {
    try {
      const client = new Candidate(options);
      if (client && typeof client.getSigningKey === "function") {
        return client;
      }
    } catch {
      // Try next candidate
    }
    try {
      const client = Candidate(options);
      if (client && typeof client.getSigningKey === "function") {
        return client;
      }
    } catch {
      // Try next candidate
    }
  }

  throw new Error("Unable to initialize jwks-rsa client.");
}

let msJwksClient = null;

function getMicrosoftSigningKey(header, callback) {
  if (!msJwksClient) {
    msJwksClient = createMsJwksClient({
      jwksUri: "https://login.microsoftonline.com/common/discovery/v2.0/keys",
      cache: true,
      rateLimit: true
    });
  }
  msJwksClient.getSigningKey(header.kid, (err, key) => {
    if (err) return callback(err);
    const signingKey = key.getPublicKey();
    callback(null, signingKey);
  });
}

function verifyMicrosoftIdToken(idToken, expectedClientId) {
  return new Promise((resolve, reject) => {
    jwt.verify(
      idToken,
      getMicrosoftSigningKey,
      {
        algorithms: ["RS256"],
        audience: expectedClientId
      },
      (err, decoded) => {
        if (err) return reject(err);
        if (!decoded || typeof decoded !== "object") {
          return reject(new Error("Invalid Microsoft ID token payload."));
        }
        const tid = String(decoded.tid || "").trim();
        const expectedIss = tid
          ? `https://login.microsoftonline.com/${tid}/v2.0`
          : "";
        if (!tid || decoded.iss !== expectedIss) {
          return reject(new Error("Invalid Microsoft ID token issuer."));
        }
        resolve(decoded);
      }
    );
  });
}

const isVercel = Boolean(process.env.VERCEL);
const BASE_STORAGE_DIR = isVercel ? "/tmp" : __dirname;

const DATA_DIR = path.join(BASE_STORAGE_DIR, "data");
const UPLOAD_DIR = path.join(BASE_STORAGE_DIR, "uploads");
const DB_FILE = path.join(DATA_DIR, "websites.json");

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
if (!fs.existsSync(DB_FILE)) {
  const repoSeedFile = path.join(__dirname, "data", "websites.json");
  const initialData = fs.existsSync(repoSeedFile)
    ? fs.readFileSync(repoSeedFile, "utf8")
    : JSON.stringify([], null, 2);
  fs.writeFileSync(DB_FILE, initialData);
}

app.use(cors());
app.use(express.json());
app.use("/uploads", express.static(UPLOAD_DIR));

function readWebsites() {
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function writeWebsites(items) {
  fs.writeFileSync(DB_FILE, JSON.stringify(items, null, 2));
}

function requireAuth(req, res, next) {
  const authHeader = req.header("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  if (!token) {
    return res.status(401).json({ message: "Sign in required." });
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired session token." });
  }
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase() || ".png";
    cb(null, `website-${Date.now()}-${crypto.randomBytes(4).toString("hex")}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5 MB
  fileFilter: (req, file, cb) => {
    if (file.mimetype && file.mimetype.startsWith("image/")) {
      cb(null, true);
    } else {
      cb(new Error("Only image files are allowed."));
    }
  }
});

// Sign in / Sign up via Google, Microsoft, or local form
app.post("/api/auth/oauth", async (req, res) => {
  try {
    const provider = String(req.body.provider || "local").toLowerCase();
    if (!["google", "microsoft", "local"].includes(provider)) {
      return res.status(400).json({ message: "Unsupported authentication provider." });
    }

    let email = String(req.body.email || "").trim().toLowerCase();
    let name = String(req.body.name || "").trim();
    let picture = String(req.body.picture || "").trim();

    if (provider === "google" && !req.body.devMode) {
      if (!req.body.idToken) {
        return res.status(400).json({ message: "Google ID token is required." });
      }
      const ticket = await googleClient.verifyIdToken({
        idToken: req.body.idToken,
        audience: GOOGLE_CLIENT_ID
      });
      const payload = ticket.getPayload();
      email = String(payload.email || "").toLowerCase();
      name = payload.name || name || "Google User";
      picture = payload.picture || picture;
    } else if (
      provider === "microsoft" &&
      !req.body.devMode &&
      req.body.idToken &&
      MICROSOFT_CLIENT_ID !== "YOUR_MICROSOFT_CLIENT_ID"
    ) {
      const msPayload = await verifyMicrosoftIdToken(req.body.idToken, MICROSOFT_CLIENT_ID);
      email = String(msPayload.email || msPayload.preferred_username || email || "")
        .trim()
        .toLowerCase();
      name = msPayload.name || name || "Microsoft User";
      picture = msPayload.picture || picture;
    }

    if (!email) {
      return res.status(400).json({ message: "Email is required to sign in." });
    }
    if (!name) {
      name = email.split("@")[0];
    }

    const ownerId = crypto
      .createHash("sha256")
      .update(`${provider}:${email}`)
      .digest("hex")
      .slice(0, 18);

    const user = { id: ownerId, name, email, provider, picture };
    const token = jwt.sign(user, JWT_SECRET, { expiresIn: "7d" });

    res.json({ token, user });
  } catch (err) {
    res.status(401).json({ message: "OAuth token verification failed." });
  }
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json(req.user);
});

// Public: Anyone can view all website cards
app.get("/api/websites", (req, res) => {
  res.json(readWebsites());
});

// Protected: Upload a website card (picture required)
app.post("/api/websites", requireAuth, upload.single("image"), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ message: "A picture of your website is required." });
  }

  const title = String(req.body.title || "").trim();
  const category = String(req.body.category || "Other").trim();
  const url = String(req.body.url || "").trim();
  const description = String(req.body.description || "").trim();

  if (!title || !description) {
    fs.unlink(path.join(UPLOAD_DIR, req.file.filename), () => {});
    return res.status(400).json({ message: "Website name and description are required." });
  }

  const websites = readWebsites();
  const newSite = {
    id: crypto.randomUUID(),
    ownerId: req.user.id,
    ownerName: req.user.name,
    ownerEmail: req.user.email,
    provider: req.user.provider,
    title,
    category,
    url,
    description,
    imageUrl: `/uploads/${req.file.filename}`,
    createdAt: new Date().toISOString().slice(0, 10)
  };

  websites.unshift(newSite);
  writeWebsites(websites);
  res.status(201).json(newSite);
});

// Protected + Owner-Only: Edit only cards uploaded by this user
app.put("/api/websites/:id", requireAuth, upload.single("image"), (req, res) => {
  const websites = readWebsites();
  const site = websites.find((s) => s.id === req.params.id);

  if (!site) {
    if (req.file) fs.unlink(path.join(UPLOAD_DIR, req.file.filename), () => {});
    return res.status(404).json({ message: "Website card not found." });
  }

  if (site.ownerId !== req.user.id) {
    if (req.file) fs.unlink(path.join(UPLOAD_DIR, req.file.filename), () => {});
    return res.status(403).json({ message: "You can only edit cards you uploaded." });
  }

  if (req.body.title !== undefined && String(req.body.title).trim()) {
    site.title = String(req.body.title).trim();
  }
  if (req.body.category !== undefined && String(req.body.category).trim()) {
    site.category = String(req.body.category).trim();
  }
  if (req.body.url !== undefined) {
    site.url = String(req.body.url).trim();
  }
  if (req.body.description !== undefined && String(req.body.description).trim()) {
    site.description = String(req.body.description).trim();
  }

  if (req.file) {
    const oldFilename = site.imageUrl ? path.basename(site.imageUrl) : "";
    if (oldFilename) {
      fs.unlink(path.join(UPLOAD_DIR, oldFilename), () => {});
    }
    site.imageUrl = `/uploads/${req.file.filename}`;
  }

  writeWebsites(websites);
  res.json(site);
});

// Protected + Owner-Only: Delete only cards uploaded by this user
app.delete("/api/websites/:id", requireAuth, (req, res) => {
  const websites = readWebsites();
  const index = websites.findIndex((s) => s.id === req.params.id);
  const apps = [];

app.get("/api/apps", (req, res) => {
  res.status(200).json(apps);
});

app.post("/api/apps", requireAuth, upload.single("image"), (req, res) => {
  const item = {
    id: `app_${Date.now()}`,
    title: req.body.title || "",
    category: req.body.category || "Other",
    url: req.body.url || "",
    description: req.body.description || "",
    imageUrl: req.file ? `/uploads/${req.file.filename}` : "",
    ownerId: req.user.id,
    ownerName: req.user.name,
    createdAt: new Date().toLocaleDateString()
  };
  apps.unshift(item);
  res.status(201).json(item);
});

app.put("/api/apps/:id", requireAuth, upload.single("image"), (req, res) => {
  const idx = apps.findIndex((x) => String(x.id) === String(req.params.id));
  if (idx === -1) return res.status(404).json({ message: "App not found" });
  if (apps[idx].ownerId !== req.user.id) return res.status(403).json({ message: "Forbidden" });
  apps[idx] = {
    ...apps[idx],
    title: req.body.title ?? apps[idx].title,
    category: req.body.category ?? apps[idx].category,
    url: req.body.url ?? apps[idx].url,
    description: req.body.description ?? apps[idx].description,
    imageUrl: req.file ? `/uploads/${req.file.filename}` : apps[idx].imageUrl
  };
  res.status(200).json(apps[idx]);
});

app.delete("/api/apps/:id", requireAuth, (req, res) => {
  const idx = apps.findIndex((x) => String(x.id) === String(req.params.id));
  if (idx === -1) return res.status(404).json({ message: "App not found" });
  if (apps[idx].ownerId !== req.user.id) return res.status(403).json({ message: "Forbidden" });
  apps.splice(idx, 1);
  res.status(200).json({ deleted: true });
});

  if (index === -1) {
    return res.status(404).json({ message: "Website card not found." });
  }

  const site = websites[index];
  if (site.ownerId !== req.user.id) {
    return res.status(403).json({ message: "You can only delete cards you uploaded." });
  }

  const oldFilename = site.imageUrl ? path.basename(site.imageUrl) : "";
  if (oldFilename) {
    fs.unlink(path.join(UPLOAD_DIR, oldFilename), () => {});
  }

  websites.splice(index, 1);
  writeWebsites(websites);
  res.json({ deleted: true });
});

app.use((err, req, res, next) => {
  if (err && err.code === "LIMIT_FILE_SIZE") {
    return res.status(400).json({ message: "Image must be 5 MB or smaller." });
  }
  if (err) {
    return res.status(400).json({ message: err.message || "Upload error." });
  }
  next();
});

if (!isVercel) {
  app.listen(PORT, () => {
    console.log(`Sam TechSolutions backend running at http://localhost:${PORT}`);
  });
}

module.exports = app;