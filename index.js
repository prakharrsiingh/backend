require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

const EMAIL_REGEX = /.+\@.+\..+/;

const studentSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, "Name is required"],
      trim: true,
      minlength: [2, "Name must be at least 2 characters"],
    },
    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      lowercase: true,
      trim: true,
      match: [EMAIL_REGEX, "Please provide a valid email"],
    },
    password: {
      type: String,
      required: [true, "Password is required"],
      minlength: [6, "Password must be at least 6 characters"],
    },
  },
  { timestamps: true }
);

studentSchema.pre("save", async function hashPassword() {
  if (!this.isModified("password")) return;
  this.password = await bcrypt.hash(this.password, 10);
});

studentSchema.methods.comparePassword = function comparePassword(password) {
  return bcrypt.compare(password, this.password);
};

const itemSchema = new mongoose.Schema(
  {
    itemName: {
      type: String,
      required: [true, "Item name is required"],
      trim: true,
    },
    description: {
      type: String,
      required: [true, "Description is required"],
      trim: true,
    },
    type: {
      type: String,
      required: [true, "Type is required"],
      enum: {
        values: ["lost", "found"],
        message: "Type must be either lost or found",
      },
    },
    location: {
      type: String,
      required: [true, "Location is required"],
      trim: true,
    },
    date: {
      type: Date,
      default: Date.now,
    },
    contactInfo: {
      type: String,
      required: [true, "Contact info is required"],
      trim: true,
    },
    reportedBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Student",
      required: true,
    },
  },
  { timestamps: true }
);

const blacklistedTokenSchema = new mongoose.Schema({
  token: { type: String, required: true, unique: true },
  expiresAt: { type: Date, required: true, index: { expires: 0 } },
});

const Student = mongoose.model("Student", studentSchema);
const Item = mongoose.model("Item", itemSchema);
const BlacklistedToken = mongoose.model("BlacklistedToken", blacklistedTokenSchema);

const formatValidationError = (error) =>
  Object.values(error.errors)
    .map((item) => item.message)
    .join(", ");

const authMiddleware = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ message: "Authorization token missing or malformed" });
    }

    const token = authHeader.split(" ")[1];
    const blockedToken = await BlacklistedToken.findOne({ token });
    if (blockedToken) {
      return res.status(401).json({ message: "Token is no longer valid. Please login again." });
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const student = await Student.findById(decoded.studentId).select("-password");

    if (!student) {
      return res.status(401).json({ message: "Student not found" });
    }

    req.token = token;
    req.jwtPayload = decoded;
    req.student = student;
    req.studentId = student._id.toString();
    next();
  } catch (error) {
    if (error.name === "TokenExpiredError") {
      return res.status(401).json({ message: "Token has expired. Please login again." });
    }
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({ message: "Invalid token" });
    }
    return res.status(500).json({ message: "Authentication failed", error: error.message });
  }
};

app.get("/", (req, res) => {
  res.json({
    message: "Lost & Found Item Management API is running",
    version: "student-item-schema-no-course",
  });
});

app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ message: "Name, email and password are required" });
    }
    if (!EMAIL_REGEX.test(email)) {
      return res.status(400).json({ message: "Please provide a valid email address" });
    }
    if (String(password).length < 6) {
      return res.status(400).json({ message: "Password must be at least 6 characters" });
    }

    const existingStudent = await Student.findOne({ email: String(email).toLowerCase() });
    if (existingStudent) {
      return res.status(409).json({ message: "Email is already registered" });
    }

    const student = new Student({ name, email, password });
    await student.save();

    res.status(201).json({
      message: "Student registered successfully",
      student: {
        id: student._id,
        name: student.name,
        email: student.email,
      },
    });
  } catch (error) {
    if (error.name === "ValidationError") {
      return res.status(400).json({ message: formatValidationError(error) });
    }
    return res.status(500).json({ message: "Registration failed", error: error.message });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ message: "Email and password are required" });
    }

    const student = await Student.findOne({ email: String(email).toLowerCase() });
    if (!student) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const isPasswordValid = await student.comparePassword(password);
    if (!isPasswordValid) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const token = jwt.sign(
      { studentId: student._id, email: student.email },
      process.env.JWT_SECRET,
      { expiresIn: "1d" }
    );

    res.json({
      message: "Login successful",
      token,
      student: {
        id: student._id,
        name: student.name,
        email: student.email,
      },
    });
  } catch (error) {
    return res.status(500).json({ message: "Login failed", error: error.message });
  }
});

app.post("/api/logout", authMiddleware, async (req, res) => {
  try {
    const tokenExpiry =
      typeof req.jwtPayload.exp === "number"
        ? new Date(req.jwtPayload.exp * 1000)
        : new Date(Date.now() + 24 * 60 * 60 * 1000);

    await BlacklistedToken.findOneAndUpdate(
      { token: req.token },
      { token: req.token, expiresAt: tokenExpiry },
      { upsert: true, setDefaultsOnInsert: true }
    );

    res.json({ message: "Logout successful. Token invalidated securely." });
  } catch (error) {
    return res.status(500).json({ message: "Logout failed", error: error.message });
  }
});

app.post("/api/items", authMiddleware, async (req, res) => {
  try {
    const { itemName, description, type, location, date, contactInfo } = req.body;

    const item = new Item({
      itemName,
      description,
      type,
      location,
      date: date || Date.now(),
      contactInfo,
      reportedBy: req.studentId,
    });

    await item.save();
    await item.populate("reportedBy", "name email");

    res.status(201).json({ message: "Item reported successfully", item });
  } catch (error) {
    if (error.name === "ValidationError") {
      return res.status(400).json({ message: formatValidationError(error) });
    }
    return res.status(500).json({ message: "Failed to add item", error: error.message });
  }
});

app.get("/api/items/search", async (req, res) => {
  try {
    const { name, itemName, type } = req.query;
    const filters = {};

    const itemNameQuery = itemName || name;
    if (itemNameQuery) {
      filters.itemName = { $regex: String(itemNameQuery), $options: "i" };
    }
    if (type) {
      filters.type = { $regex: String(type), $options: "i" };
    }

    const items = await Item.find(filters)
      .populate("reportedBy", "name email")
      .sort({ createdAt: -1 });

    res.json({ count: items.length, items });
  } catch (error) {
    return res.status(500).json({ message: "Search failed", error: error.message });
  }
});

app.get("/api/items", async (req, res) => {
  try {
    const items = await Item.find()
      .populate("reportedBy", "name email")
      .sort({ createdAt: -1 });

    res.json({ count: items.length, items });
  } catch (error) {
    return res.status(500).json({ message: "Failed to fetch items", error: error.message });
  }
});

app.get("/api/items/:id", async (req, res) => {
  try {
    const item = await Item.findById(req.params.id).populate("reportedBy", "name email");

    if (!item) {
      return res.status(404).json({ message: "Item not found" });
    }

    res.json({ item });
  } catch (error) {
    if (error.name === "CastError") {
      return res.status(400).json({ message: "Invalid item ID" });
    }
    return res.status(500).json({ message: "Failed to fetch item", error: error.message });
  }
});

app.put("/api/items/:id", authMiddleware, async (req, res) => {
  try {
    const item = await Item.findById(req.params.id);

    if (!item) {
      return res.status(404).json({ message: "Item not found" });
    }

    if (item.reportedBy.toString() !== req.studentId) {
      return res.status(403).json({ message: "You can update only your own entries" });
    }

    const allowedFields = ["itemName", "description", "type", "location", "date", "contactInfo"];
    allowedFields.forEach((field) => {
      if (req.body[field] !== undefined) {
        item[field] = req.body[field];
      }
    });

    await item.save();
    await item.populate("reportedBy", "name email");

    res.json({ message: "Item updated successfully", item });
  } catch (error) {
    if (error.name === "ValidationError") {
      return res.status(400).json({ message: formatValidationError(error) });
    }
    if (error.name === "CastError") {
      return res.status(400).json({ message: "Invalid item ID" });
    }
    return res.status(500).json({ message: "Failed to update item", error: error.message });
  }
});

app.delete("/api/items/:id", authMiddleware, async (req, res) => {
  try {
    const item = await Item.findById(req.params.id);

    if (!item) {
      return res.status(404).json({ message: "Item not found" });
    }

    if (item.reportedBy.toString() !== req.studentId) {
      return res.status(403).json({ message: "You can delete only your own entries" });
    }

    await item.deleteOne();
    res.json({ message: "Item deleted successfully" });
  } catch (error) {
    if (error.name === "CastError") {
      return res.status(400).json({ message: "Invalid item ID" });
    }
    return res.status(500).json({ message: "Failed to delete item", error: error.message });
  }
});

app.use((req, res) => {
  res.status(404).json({ message: `Route ${req.method} ${req.originalUrl} not found` });
});

const PORT = process.env.PORT || 7000;

const startServer = async () => {
  try {
    await mongoose.connect(process.env.MONGO_URI);
    console.log("MongoDB connected");
    app.listen(PORT, () => {
      console.log(`Server running on http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error("MongoDB connection error:", error.message);
    process.exit(1);
  }
};

startServer();
