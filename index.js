const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const { MongoClient, ObjectId } = require("mongodb");
const { createLocalJWKSet, jwtVerify, createRemoteJWKSet } = require("jose-cjs");


dotenv.config();

const app = express();

const PORT = process.env.PORT;
app.use(cors());
app.use(express.json());
const client = new MongoClient(process.env.MONGODB_URI);

const JWKS = createRemoteJWKSet(
  new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
);

const verifyToken = async (req, res, next) => {
  const authHeader = req?.headers?.authorization;

  if (!authHeader) {
    return res.status(401).json({ message: "Unauthorized" });
  }
  const token = authHeader.split(" ")[1];
  if (!token) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  try {
    const { payload } = await jwtVerify(token, JWKS);
    console.log(payload);

    next();
  } catch (error) {
    return res.status(403).json({ message: "Forbidden" });
  }
};

async function connectToMongoDB() {
  try {
    await client.connect();

    const db = client.db("wanderlast");
    const destinationCollection = db.collection("destinations");
    const bookingCollection = db.collection("bookings");

    // Get api for data share backend to front-end
    app.get("/destination",  async (req, res) => {
      const resultData = await destinationCollection.find().toArray();

      res.json(resultData);
    });

    // post api for data collect from frontend
    app.post("/destination", verifyToken, async (req, res) => {
      const destinationData = req.body;
      // console.log(destinationData);

      const result = await destinationCollection.insertOne(destinationData);

      res.json(result);
    });

    // get api for data share and match for details page.
    app.get("/destination/:id", verifyToken, async (req, res) => {
      const { id } = req.params;
      const result = await destinationCollection.findOne({
        _id: new ObjectId(id),
      });
      res.json(result);
    });

    //Post api for data collect from frontend to backend
    app.post("/booking", verifyToken, async (req, res) => {
      const bookingData = req.body;
      const result = await bookingCollection.insertOne(bookingData);
      res.json(result);
    });

    //Get api for data pass from backend to backend for my bookings page!
    app.get("/booking/:userId", verifyToken, async (req, res) => {
      const { userId } = req.params;
      const result = await bookingCollection
        .find({
          userId: userId,
        })
        .toArray();
      res.json(result);
    });

    // Delate api for booking cancel
    app.delete("/booking/:bookingId", verifyToken, async (req, res) => {
      const { bookingId } = req.params;
      const result = await bookingCollection.deleteOne({
        _id: new ObjectId(bookingId),
      });
      res.json(result);
    });

    //update api for data update forntend to backend
    app.patch("/destination/:id", verifyToken, async (req, res) => {
      const { id } = req.params;
      const updateData = req.body;
      const result = await destinationCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: updateData },
      );

      res.json(result);
    });

    //Delate api for the delate any item
    app.delete("/destination/:id", verifyToken, async (req, res) => {
      const { id } = req.params;
      const result = await destinationCollection.deleteOne({
        _id: new ObjectId(id),
      });
      res.json(result);
    });

    // console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.dir(err);
  }
}

// Call this only when your application terminates
async function disconnectFromMongoDB() {
  await client.close();
}

//mongodb connect
async function startServer() {
  await connectToMongoDB();

  //crud oparatrion
  app.get("/", (req, res) => {
    res.send("Server is running fine!");
  });

  app.listen(PORT, () => {
    // console.log(`server runningon port ${PORT}`);
  });
}

// Call mongodb connect
startServer();
