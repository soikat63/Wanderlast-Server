const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const { MongoClient, ObjectId } = require("mongodb");
const { createRemoteJWKSet, jwtVerify } = require("jose-cjs");

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

const allowedOrigins = ["http://localhost:3000", process.env.CLIENT_URL].filter(
  Boolean,
);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }

      return callback(new Error("Origin not allowed by CORS"));
    },
    methods: ["GET", "POST", "PATCH", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization"],
  }),
);

app.use(express.json());

const mongoUri = process.env.MONGODB_URI;

if (!mongoUri) {
  throw new Error("MONGODB_URI is not configured.");
}

const mongoClient = new MongoClient(mongoUri, {
  serverSelectionTimeoutMS: 8000,
});

let databasePromise;

const getDatabase = async () => {
  if (!databasePromise) {
    console.log("Connecting to MongoDB...");

    databasePromise = mongoClient
      .connect()
      .then((client) => {
        console.log("MongoDB connected.");
        return client.db("wanderlast");
      })
      .catch((error) => {
        databasePromise = null;
        console.error("MongoDB connection failed:", error);
        throw error;
      });
  }

  return databasePromise;
};

let jwks;

const getJWKS = () => {
  if (!jwks) {
    if (!process.env.CLIENT_URL) {
      throw new Error("CLIENT_URL is not configured.");
    }

    jwks = createRemoteJWKSet(
      new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
    );
  }

  return jwks;
};

const asyncHandler = (handler) => {
  return (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
};

const verifyToken = asyncHandler(async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  const [scheme, token] = authHeader.split(" ");

  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ message: "Invalid authorization header" });
  }

  try {
    console.log("Starting token verification...");

    const { payload } = await jwtVerify(token, getJWKS());

    console.log("Token verification completed.");
    req.user = payload;

    next();
  } catch (error) {
    console.error("Token verification failed:", error);

    return res.status(403).json({
      message: "Forbidden",
    });
  }
});

const validateObjectId = (id, res) => {
  if (!ObjectId.isValid(id)) {
    res.status(400).json({ message: "Invalid ID" });
    return false;
  }

  return true;
};

app.get("/", (req, res) => {
  res.send("Server is running fine!");
});

app.get(
  "/health",
  asyncHandler(async (req, res) => {
    const db = await getDatabase();

    await db.command({ ping: 1 });

    res.json({
      success: true,
      message: "Server and database are running.",
    });
  }),
);

app.get(
  "/destination",
  asyncHandler(async (req, res) => {
    const db = await getDatabase();
    const destinationCollection = db.collection("destinations");

    const result = await destinationCollection.find().toArray();

    res.json(result);
  }),
);

app.post(
  "/destination",
  verifyToken,
  asyncHandler(async (req, res) => {
    const db = await getDatabase();
    const destinationCollection = db.collection("destinations");

    const result = await destinationCollection.insertOne(req.body);

    res.status(201).json(result);
  }),
);

app.get(
  "/destination/:id",
  verifyToken,
  asyncHandler(async (req, res) => {
    const { id } = req.params;

    if (!validateObjectId(id, res)) return;

    const db = await getDatabase();
    const destinationCollection = db.collection("destinations");

    const result = await destinationCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!result) {
      return res.status(404).json({ message: "Destination not found" });
    }

    res.json(result);
  }),
);

app.post(
  "/booking",
  verifyToken,
  asyncHandler(async (req, res) => {
    const db = await getDatabase();
    const bookingCollection = db.collection("bookings");

    const result = await bookingCollection.insertOne(req.body);

    res.status(201).json(result);
  }),
);

app.get(
  "/booking/:userId",
  verifyToken,
  asyncHandler(async (req, res) => {
    const { userId } = req.params;

    const db = await getDatabase();
    const bookingCollection = db.collection("bookings");

    const result = await bookingCollection.find({ userId }).toArray();

    res.json(result);
  }),
);

app.delete(
  "/booking/:bookingId",
  verifyToken,
  asyncHandler(async (req, res) => {
    const { bookingId } = req.params;

    if (!validateObjectId(bookingId, res)) return;

    console.log("Starting booking deletion...");

    const db = await getDatabase();
    const bookingCollection = db.collection("bookings");

    const result = await bookingCollection.deleteOne({
      _id: new ObjectId(bookingId),
    });

    console.log("Booking deletion completed:", result);

    if (result.deletedCount === 0) {
      return res.status(404).json({ message: "Booking not found" });
    }

    res.json({
      success: true,
      message: "Booking deleted successfully.",
      result,
    });
  }),
);

app.patch(
  "/destination/:id",
  verifyToken,
  asyncHandler(async (req, res) => {
    const { id } = req.params;

    if (!validateObjectId(id, res)) return;

    const db = await getDatabase();
    const destinationCollection = db.collection("destinations");

    const result = await destinationCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: req.body },
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ message: "Destination not found" });
    }

    res.json(result);
  }),
);

app.delete(
  "/destination/:id",
  verifyToken,
  asyncHandler(async (req, res) => {
    const { id } = req.params;

    if (!validateObjectId(id, res)) return;

    const db = await getDatabase();
    const destinationCollection = db.collection("destinations");

    const result = await destinationCollection.deleteOne({
      _id: new ObjectId(id),
    });

    if (result.deletedCount === 0) {
      return res.status(404).json({ message: "Destination not found" });
    }

    res.json({
      success: true,
      message: "Destination deleted successfully.",
      result,
    });
  }),
);

app.use((error, req, res, next) => {
  console.error("Server error:", error);

  res.status(500).json({
    message: "Internal server error",
  });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
  });
}

module.exports = app;
