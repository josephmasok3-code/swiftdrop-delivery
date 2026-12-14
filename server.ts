import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express, { NextFunction, Request, Response } from 'express';
import { createServer as createViteServer } from 'vite';
import {
  calculateDeliveryFareFcfa,
  CameroonCity,
  DeliveryOrder,
  ORDER_STATUS_STEPS,
  OrderStatus,
  PackageSize,
  PAYMENT_METHODS,
  PaymentMethod,
  PublicOrderTracking,
  Rider,
} from './src/types/delivery';

interface AdminSettings {
  pinHash: string;
  pinSalt: string;
  sessionSecret: string;
  dispatchWhatsapp: string;
}

interface DatabaseSchema {
  orders: DeliveryOrder[];
  riders: Rider[];
  settings: AdminSettings;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.join(DATA_DIR, 'swiftdrop-db.json');

const VALID_CITIES: CameroonCity[] = [
  'Douala',
  'Yaoundé',
  'Buea',
  'Bamenda',
  'Bafoussam',
];
const VALID_SIZES: PackageSize[] = ['Small', 'Medium', 'Large'];

function hashPin(pin: string, salt: string): string {
  return crypto.createHmac('sha256', salt).update(pin).digest('hex');
}

function createInitialDb(): DatabaseSchema {
  const pinSalt = crypto.randomBytes(16).toString('hex');
  const sessionSecret = crypto.randomBytes(32).toString('hex');
  const now = new Date().toISOString();
  const earlier = new Date(Date.now() - 1000 * 60 * 145).toISOString();
  const yesterday = new Date(Date.now() - 1000 * 60 * 320).toISOString();

  const riders: Rider[] = [
    {
      id: 'rider-1',
      name: 'Jean-Claude Mbarga',
      route: 'Douala ↔ Yaoundé',
      plate: 'LT-482-AC',
      whatsapp: '237677412890',
      createdAt: yesterday,
    },
    {
      id: 'rider-2',
      name: 'Emmanuel Ndifor',
      route: 'Douala ↔ Buea / Yaoundé',
      plate: 'SW-915-BG',
      whatsapp: '237655839210',
      createdAt: yesterday,
    },
  ];

  const orders: DeliveryOrder[] = [
    {
      trackingCode: 'DLV-2026-501',
      pickupCity: 'Douala',
      dropoffCity: 'Yaoundé',
      pickupLat: 4.0511,
      pickupLng: 9.7043,
      dropoffLat: 3.8895,
      dropoffLng: 11.5123,
      pickupLandmark: 'Akwa, Boulevard de la Liberté (near MTN Agency)',
      dropoffLandmark: 'Bastos, Rue 1.792 (opposite Total Station)',
      packageSize: 'Medium',
      itemDescription: 'Sealed legal contract box & laptop charger',
      senderName: 'Brice Kamga',
      senderPhone: '237671243229',
      receiverName: 'Nadine Fokam',
      receiverPhone: '237699451820',
      feeFcfa: 5000,
      paymentMethod: 'Mobile Money',
      status: 'In Transit Between Cities',
      assignedRiderId: 'rider-1',
      assignedRiderName: 'Jean-Claude Mbarga',
      assignedRiderPlate: 'LT-482-AC',
      assignedRiderWhatsapp: '237677412890',
      createdAt: earlier,
      updatedAt: now,
    },
    {
      trackingCode: 'DLV-2026-502',
      pickupCity: 'Yaoundé',
      dropoffCity: 'Douala',
      pickupLat: 3.8226,
      pickupLng: 11.5186,
      dropoffLat: 4.0272,
      dropoffLng: 9.7014,
      pickupLandmark: 'Carrefour Mvan Express Hub',
      dropoffLandmark: 'Bonapriso, Rue Koloko (near Clinique)',
      packageSize: 'Small',
      itemDescription: 'Medical lab documents & sealed specimen pouch',
      senderName: 'Dr. Paul Tchouassi',
      senderPhone: '237675118340',
      receiverName: 'Claire Ewane',
      receiverPhone: '237690227415',
      feeFcfa: 4000,
      paymentMethod: 'Cash on Delivery',
      status: 'Arrived / Ready for Pickup',
      assignedRiderId: 'rider-2',
      assignedRiderName: 'Emmanuel Ndifor',
      assignedRiderPlate: 'SW-915-BG',
      assignedRiderWhatsapp: '237655839210',
      createdAt: yesterday,
      updatedAt: now,
    },
  ];

  return {
    orders,
    riders,
    settings: {
      pinHash: hashPin('2026', pinSalt),
      pinSalt,
      sessionSecret,
      dispatchWhatsapp: '237671243229',
    },
  };
}

function readDb(): DatabaseSchema {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_FILE)) {
    const initial = createInitialDb();
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), 'utf-8');
    return initial;
  }
  const raw = fs.readFileSync(DB_FILE, 'utf-8');
  return JSON.parse(raw) as DatabaseSchema;
}

function writeDb(data: DatabaseSchema): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const tempFile = `${DB_FILE}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(data, null, 2), 'utf-8');
  fs.renameSync(tempFile, DB_FILE);
}

function createAdminToken(secret: string): string {
  const payload = JSON.stringify({
    role: 'owner',
    exp: Date.now() + 1000 * 60 * 60 * 24,
  });
  const encoded = Buffer.from(payload).toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyAdminToken(token: string | undefined, secret: string): boolean {
  if (!token) return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [encoded, sig] = parts;
  const expected = crypto
    .createHmac('sha256', secret)
    .update(encoded)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length) return false;
  if (!crypto.timingSafeEqual(sigBuf, expBuf)) return false;

  try {
    const decoded = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf-8')
    ) as { role: string; exp: number };
    return decoded.role === 'owner' && decoded.exp > Date.now();
  } catch {
    return false;
  }
}

function toPublicTracking(
  order: DeliveryOrder,
  dispatchWhatsapp: string
): PublicOrderTracking {
  return {
    trackingCode: order.trackingCode,
    pickupCity: order.pickupCity,
    dropoffCity: order.dropoffCity,
    pickupLat: order.pickupLat,
    pickupLng: order.pickupLng,
    dropoffLat: order.dropoffLat,
    dropoffLng: order.dropoffLng,
    pickupLandmark: order.pickupLandmark,
    dropoffLandmark: order.dropoffLandmark,
    dropoffMapLink: order.dropoffMapLink ?? null,
    packageSize: order.packageSize,
    itemDescription: order.itemDescription,
    senderName: order.senderName,
    receiverName: order.receiverName,
    feeFcfa: order.feeFcfa,
    paymentMethod: order.paymentMethod,
    status: order.status,
    assignedRiderName: order.assignedRiderName,
    assignedRiderPlate: order.assignedRiderPlate,
    dispatchWhatsapp,
    createdAt: order.createdAt,
    updatedAt: order.updatedAt,
  };
}

function generateTrackingCode(existingOrders: DeliveryOrder[]): string {
  const existingSet = new Set(existingOrders.map((o) => o.trackingCode));
  for (let i = 0; i < 25; i++) {
    const num = Math.floor(100 + Math.random() * 900);
    const candidate = `DLV-2026-${num}`;
    if (!existingSet.has(candidate)) {
      return candidate;
    }
  }
  return `DLV-2026-${Date.now().toString().slice(-4)}`;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith('Bearer ')
    ? authHeader.slice(7)
    : undefined;
  const db = readDb();
  if (!verifyAdminToken(token, db.settings.sessionSecret)) {
    res.status(401).json({ error: 'Admin PIN verification required.' });
    return;
  }
  next();
}

async function startServer() {
  // Ensure database file is initialized on startup
  readDb();

  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Public: Create parcel order
  app.post('/api/orders', (req: Request, res: Response) => {
    const body = req.body ?? {};
    const pickupCity = body.pickupCity as CameroonCity;
    const dropoffCity = body.dropoffCity as CameroonCity;
    const packageSize = body.packageSize as PackageSize;
    const paymentMethod = body.paymentMethod as PaymentMethod;

    if (!VALID_CITIES.includes(pickupCity) || !VALID_CITIES.includes(dropoffCity)) {
      res.status(400).json({ error: 'Please select valid Cameroon cities.' });
      return;
    }
    if (!VALID_SIZES.includes(packageSize)) {
      res.status(400).json({ error: 'Please select a valid package size.' });
      return;
    }
    if (!PAYMENT_METHODS.includes(paymentMethod)) {
      res.status(400).json({ error: 'Please select a valid payment method.' });
      return;
    }

    const pickupLat = Number(body.pickupLat);
    const pickupLng = Number(body.pickupLng);
    const dropoffLat = Number(body.dropoffLat);
    const dropoffLng = Number(body.dropoffLng);

    if (
      !Number.isFinite(pickupLat) ||
      !Number.isFinite(pickupLng) ||
      !Number.isFinite(dropoffLat) ||
      !Number.isFinite(dropoffLng)
    ) {
      res.status(400).json({ error: 'Valid GPS coordinates are required.' });
      return;
    }

    const itemDescription = String(body.itemDescription ?? '').trim().slice(0, 240);
    const senderName = String(body.senderName ?? '').trim().slice(0, 100);
    const senderPhone = String(body.senderPhone ?? '').trim().slice(0, 30);
    const receiverName = String(body.receiverName ?? '').trim().slice(0, 100);
    const receiverPhone = String(body.receiverPhone ?? '').trim().slice(0, 30);
    const pickupLandmark = String(body.pickupLandmark ?? '').trim().slice(0, 160);
    const dropoffLandmark = String(body.dropoffLandmark ?? '').trim().slice(0, 160);
    const rawDropoffMapLink = String(body.dropoffMapLink ?? '').trim().slice(0, 500);
    const dropoffMapLink =
      rawDropoffMapLink && /^https?:\/\//i.test(rawDropoffMapLink)
        ? rawDropoffMapLink
        : null;

    if (
      !itemDescription ||
      !senderName ||
      !senderPhone ||
      !receiverName ||
      !receiverPhone
    ) {
      res.status(400).json({
        error:
          'Item description, sender details, and receiver details are required.',
      });
      return;
    }

    const db = readDb();
    const now = new Date().toISOString();
    const trackingCode = generateTrackingCode(db.orders);
    const feeFcfa = calculateDeliveryFareFcfa(
      pickupCity,
      dropoffCity,
      packageSize
    );

    const newOrder: DeliveryOrder = {
      trackingCode,
      pickupCity,
      dropoffCity,
      pickupLat,
      pickupLng,
      dropoffLat,
      dropoffLng,
      pickupLandmark: pickupLandmark || `${pickupCity} Pickup Pin`,
      dropoffLandmark: dropoffLandmark || `${dropoffCity} Drop-off Pin`,
      dropoffMapLink,
      packageSize,
      itemDescription,
      senderName,
      senderPhone,
      receiverName,
      receiverPhone,
      feeFcfa,
      paymentMethod,
      status: 'Order Placed',
      assignedRiderId: null,
      assignedRiderName: null,
      assignedRiderPlate: null,
      assignedRiderWhatsapp: null,
      createdAt: now,
      updatedAt: now,
    };

    db.orders.unshift(newOrder);
    writeDb(db);

    res
      .status(201)
      .json(toPublicTracking(newOrder, db.settings.dispatchWhatsapp));
  });

  // Public: Track order by tracking code (redacts customer phone numbers)
  app.get('/api/orders/track/:code', (req: Request, res: Response) => {
    const code = String(req.params.code ?? '').trim().toUpperCase();
    if (!code) {
      res.status(400).json({ error: 'Tracking code is required.' });
      return;
    }
    const db = readDb();
    const found = db.orders.find((o) => o.trackingCode.toUpperCase() === code);
    if (!found) {
      res
        .status(404)
        .json({ error: `No parcel found with tracking code ${code}.` });
      return;
    }
    res.json(toPublicTracking(found, db.settings.dispatchWhatsapp));
  });

  // Admin: Verify 4-digit PIN
  app.post('/api/admin/verify-pin', (req: Request, res: Response) => {
    const pin = String(req.body?.pin ?? '').trim();
    if (!/^\d{4}$/.test(pin)) {
      res.status(400).json({ error: 'Enter a valid 4-digit PIN.' });
      return;
    }
    const db = readDb();
    const incomingHash = hashPin(pin, db.settings.pinSalt);
    if (incomingHash !== db.settings.pinHash) {
      res.status(401).json({ error: 'Incorrect Admin PIN. Try again.' });
      return;
    }
    const token = createAdminToken(db.settings.sessionSecret);
    res.json({
      token,
      dispatchWhatsapp: db.settings.dispatchWhatsapp,
    });
  });

  // Admin: List all orders (includes customer phone numbers & full GPS pins)
  app.get('/api/admin/orders', requireAdmin, (_req: Request, res: Response) => {
    const db = readDb();
    res.json({
      orders: db.orders,
      dispatchWhatsapp: db.settings.dispatchWhatsapp,
    });
  });

  // Admin: Update order status or assigned rider
  app.patch(
    '/api/admin/orders/:code',
    requireAdmin,
    (req: Request, res: Response) => {
      const code = String(req.params.code ?? '').trim().toUpperCase();
      const db = readDb();
      const orderIndex = db.orders.findIndex(
        (o) => o.trackingCode.toUpperCase() === code
      );
      if (orderIndex === -1) {
        res.status(404).json({ error: 'Order not found.' });
        return;
      }

      const order = { ...db.orders[orderIndex] };
      const { status, assignedRiderId } = req.body ?? {};

      if (status !== undefined) {
        if (!ORDER_STATUS_STEPS.includes(status as OrderStatus)) {
          res.status(400).json({ error: 'Invalid order status.' });
          return;
        }
        order.status = status as OrderStatus;
      }

      if (assignedRiderId !== undefined) {
        if (assignedRiderId === null || assignedRiderId === '') {
          order.assignedRiderId = null;
          order.assignedRiderName = null;
          order.assignedRiderPlate = null;
          order.assignedRiderWhatsapp = null;
        } else {
          const rider = db.riders.find((r) => r.id === assignedRiderId);
          if (!rider) {
            res.status(404).json({ error: 'Selected rider not found.' });
            return;
          }
          order.assignedRiderId = rider.id;
          order.assignedRiderName = rider.name;
          order.assignedRiderPlate = rider.plate;
          order.assignedRiderWhatsapp = rider.whatsapp;
        }
      }

      order.updatedAt = new Date().toISOString();
      db.orders[orderIndex] = order;
      writeDb(db);
      res.json(order);
    }
  );

  // Admin: List saved riders
  app.get('/api/admin/riders', requireAdmin, (_req: Request, res: Response) => {
    const db = readDb();
    res.json({ riders: db.riders });
  });

  // Admin: Add new rider
  app.post('/api/admin/riders', requireAdmin, (req: Request, res: Response) => {
    const name = String(req.body?.name ?? '').trim().slice(0, 100);
    const route = String(req.body?.route ?? '').trim().slice(0, 120);
    const plate = String(req.body?.plate ?? '').trim().slice(0, 40);
    const whatsapp = String(req.body?.whatsapp ?? '').trim().slice(0, 30);

    if (!name || !route || !plate || !whatsapp) {
      res
        .status(400)
        .json({ error: 'Name, route, vehicle plate, and WhatsApp are required.' });
      return;
    }

    const db = readDb();
    const rider: Rider = {
      id: `rider-${crypto.randomBytes(4).toString('hex')}`,
      name,
      route,
      plate,
      whatsapp,
      createdAt: new Date().toISOString(),
    };
    db.riders.push(rider);
    writeDb(db);
    res.status(201).json(rider);
  });

  // Admin: Edit rider
  app.put(
    '/api/admin/riders/:id',
    requireAdmin,
    (req: Request, res: Response) => {
      const id = String(req.params.id ?? '').trim();
      const name = String(req.body?.name ?? '').trim().slice(0, 100);
      const route = String(req.body?.route ?? '').trim().slice(0, 120);
      const plate = String(req.body?.plate ?? '').trim().slice(0, 40);
      const whatsapp = String(req.body?.whatsapp ?? '').trim().slice(0, 30);

      if (!name || !route || !plate || !whatsapp) {
        res.status(400).json({
          error: 'Name, route, vehicle plate, and WhatsApp are required.',
        });
        return;
      }

      const db = readDb();
      const idx = db.riders.findIndex((r) => r.id === id);
      if (idx === -1) {
        res.status(404).json({ error: 'Rider not found.' });
        return;
      }

      const updated: Rider = {
        ...db.riders[idx],
        name,
        route,
        plate,
        whatsapp,
      };
      db.riders[idx] = updated;

      // Sync assigned orders referencing this rider
      db.orders = db.orders.map((order) =>
        order.assignedRiderId === id
          ? {
              ...order,
              assignedRiderName: updated.name,
              assignedRiderPlate: updated.plate,
              assignedRiderWhatsapp: updated.whatsapp,
            }
          : order
      );

      writeDb(db);
      res.json(updated);
    }
  );

  // Admin: Delete rider
  app.delete(
    '/api/admin/riders/:id',
    requireAdmin,
    (req: Request, res: Response) => {
      const id = String(req.params.id ?? '').trim();
      const db = readDb();
      const before = db.riders.length;
      db.riders = db.riders.filter((r) => r.id !== id);
      if (db.riders.length === before) {
        res.status(404).json({ error: 'Rider not found.' });
        return;
      }
      writeDb(db);
      res.json({ ok: true });
    }
  );

  // Admin: Update settings (Change 4-digit PIN and/or dispatch WhatsApp)
  app.post(
    '/api/admin/settings',
    requireAdmin,
    (req: Request, res: Response) => {
      const db = readDb();
      const { currentPin, newPin, dispatchWhatsapp } = req.body ?? {};

      if (newPin !== undefined && newPin !== '') {
        const cur = String(currentPin ?? '').trim();
        const next = String(newPin ?? '').trim();
        if (hashPin(cur, db.settings.pinSalt) !== db.settings.pinHash) {
          res.status(400).json({ error: 'Current Admin PIN is incorrect.' });
          return;
        }
        if (!/^\d{4}$/.test(next)) {
          res.status(400).json({ error: 'New PIN must be exactly 4 digits.' });
          return;
        }
        const newSalt = crypto.randomBytes(16).toString('hex');
        db.settings.pinSalt = newSalt;
        db.settings.pinHash = hashPin(next, newSalt);
      }

      if (dispatchWhatsapp !== undefined) {
        const cleaned = String(dispatchWhatsapp).trim().slice(0, 30);
        if (!cleaned) {
          res
            .status(400)
            .json({ error: 'Dispatch WhatsApp number cannot be empty.' });
          return;
        }
        db.settings.dispatchWhatsapp = cleaned;
      }

      writeDb(db);
      res.json({
        ok: true,
        dispatchWhatsapp: db.settings.dispatchWhatsapp,
      });
    }
  );

  const httpServer = http.createServer(app);
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true, ws: { server: httpServer } },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const PORT = 3000;
  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`SwiftDrop Delivery running on http://localhost:${PORT}`);
  });
}

startServer();
