// server.js
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();

// Middleware
app.use(cors());
app.use(express.json());

// MongoDB connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/eventfinder', {
  useNewUrlParser: true,
  useUnifiedTopology: true
});

// User Schema
const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['attendee', 'host'], default: 'attendee' },
  createdAt: { type: Date, default: Date.now }
});

// Event Schema
const eventSchema = new mongoose.Schema({
  name: { type: String, required: true },
  type: { type: String, required: true },
  date: { type: Date, required: true },
  time: { type: String, required: true },
  location: {
    address: { type: String, required: true },
    coordinates: {
      type: {
        type: String,
        enum: ['Point'],
        default: 'Point'
      },
      coordinates: {
        type: [Number], // [longitude, latitude]
        required: true
      }
    }
  },
  description: { type: String, required: true },
  image: { type: String, required: true },
  hostId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

// Create geospatial index for location queries
eventSchema.index({ 'location.coordinates': '2dsphere' });

const User = mongoose.model('User', userSchema);
const Event = mongoose.model('Event', eventSchema);

// Auth middleware
const authMiddleware = async (req, res, next) => {
  try {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    if (!token) {
      throw new Error();
    }
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'secret');
    const user = await User.findById(decoded.userId).select('-password');
    if (!user) {
      throw new Error();
    }
    req.user = user;
    req.token = token;
    next();
  } catch (error) {
    res.status(401).send({ error: 'Please authenticate' });
  }
};

// Host-only middleware
const hostMiddleware = async (req, res, next) => {
  if (req.user.role !== 'host') {
    return res.status(403).send({ error: 'Access denied. Host privileges required.' });
  }
  next();
};

// Routes

// Auth routes
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, role } = req.body;
    
    // Check if user exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).send({ error: 'Email already registered' });
    }
    
    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);
    
    // Create user
    const user = new User({
      email,
      password: hashedPassword,
      role: role || 'attendee'
    });
    
    await user.save();
    
    // Generate token
    const token = jwt.sign(
      { userId: user._id }, 
      process.env.JWT_SECRET || 'secret',
      { expiresIn: '7d' }
    );
    
    res.status(201).send({
      user: {
        id: user._id,
        email: user.email,
        role: user.role
      },
      token
    });
  } catch (error) {
    res.status(400).send({ error: error.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    // Find user
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).send({ error: 'Invalid credentials' });
    }
    
    // Check password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).send({ error: 'Invalid credentials' });
    }
    
    // Generate token
    const token = jwt.sign(
      { userId: user._id }, 
      process.env.JWT_SECRET || 'secret',
      { expiresIn: '7d' }
    );
    
    res.send({
      user: {
        id: user._id,
        email: user.email,
        role: user.role
      },
      token
    });
  } catch (error) {
    res.status(400).send({ error: error.message });
  }
});

// Event routes

// Helper function to transform event location data
function transformEventLocation(event) {
  if (event.location && event.location.coordinates) {
    return {
      ...event,
      location: {
        address: event.location.address,
        lat: event.location.coordinates.coordinates[1],
        lng: event.location.coordinates.coordinates[0]
      }
    };
  }
  return event;
}

// Get all events (public)
app.get('/api/events', async (req, res) => {
  try {
    const { keyword, city, type, dateFrom, dateTo, lat, lng, radius } = req.query;
    let filter = {};
    
    // Keyword search
    if (keyword) {
      filter.$or = [
        { name: { $regex: keyword, $options: 'i' } },
        { description: { $regex: keyword, $options: 'i' } },
        { type: { $regex: keyword, $options: 'i' } }
      ];
    }
    
    // City search
    if (city) {
      filter['location.address'] = { $regex: city, $options: 'i' };
    }
    
    // Type filter
    if (type) {
      filter.type = type;
    }
    
    // Date range filter
    if (dateFrom || dateTo) {
      filter.date = {};
      if (dateFrom) filter.date.$gte = new Date(dateFrom);
      if (dateTo) filter.date.$lte = new Date(dateTo);
    }
    
    let query = Event.find(filter);
    
    // Location-based search if coordinates provided
    if (lat && lng && radius) {
      const radiusInMeters = parseFloat(radius) * 1000;
      filter['location.coordinates'] = {
        $near: {
          $geometry: {
            type: 'Point',
            coordinates: [parseFloat(lng), parseFloat(lat)]
          },
          $maxDistance: radiusInMeters
        }
      };
    }
    
    const events = await query
      .populate('hostId', 'email')
      .sort({ date: 1 });
    
    // Transform location data for response
    const transformedEvents = events.map(event => {
      const transformed = event.toObject();
      return transformEventLocation(transformed);
    });
    
    res.send(transformedEvents);
  } catch (error) {
    res.status(500).send({ error: error.message });
  }
});

// Get single event (public)
app.get('/api/events/:id', async (req, res) => {
  try {
    const event = await Event.findById(req.params.id)
      .populate('hostId', 'email');
    
    if (!event) {
      return res.status(404).send({ error: 'Event not found' });
    }
    
    // Transform location data for response
    const transformed = event.toObject();
    const response = transformEventLocation(transformed);
    
    res.send(response);
  } catch (error) {
    res.status(500).send({ error: error.message });
  }
});

// Create event (host only)
app.post('/api/events', authMiddleware, hostMiddleware, async (req, res) => {
  try {
    // Transform location data to GeoJSON format
    const eventData = {
      ...req.body,
      location: {
        address: req.body.location.address,
        coordinates: {
          type: 'Point',
          coordinates: [req.body.location.lng, req.body.location.lat] // GeoJSON uses [lng, lat]
        }
      },
      hostId: req.user._id
    };
    
    const event = new Event(eventData);
    await event.save();
    
    // Transform back for response
    const response = event.toObject();
    response.location = {
      address: event.location.address,
      lat: event.location.coordinates.coordinates[1],
      lng: event.location.coordinates.coordinates[0]
    };
    
    res.status(201).send(response);
  } catch (error) {
    res.status(400).send({ error: error.message });
  }
});

// Update event (host only, own events)
app.put('/api/events/:id', authMiddleware, hostMiddleware, async (req, res) => {
  try {
    const event = await Event.findById(req.params.id);
    
    if (!event) {
      return res.status(404).send({ error: 'Event not found' });
    }
    
    // Check ownership
    if (event.hostId.toString() !== req.user._id.toString()) {
      return res.status(403).send({ error: 'You can only update your own events' });
    }
    
    // Update fields
    const updates = ['name', 'type', 'date', 'time', 'description', 'image'];
    updates.forEach(update => {
      if (req.body[update] !== undefined) {
        event[update] = req.body[update];
      }
    });
    
    // Update location if provided
    if (req.body.location) {
      event.location = {
        address: req.body.location.address,
        coordinates: {
          type: 'Point',
          coordinates: [req.body.location.lng, req.body.location.lat]
        }
      };
    }
    
    event.updatedAt = Date.now();
    await event.save();
    
    // Transform location data for response
    const transformed = event.toObject();
    const response = transformEventLocation(transformed);
    
    res.send(response);
  } catch (error) {
    res.status(400).send({ error: error.message });
  }
});

// Delete event (host only, own events)
app.delete('/api/events/:id', authMiddleware, hostMiddleware, async (req, res) => {
  try {
    const event = await Event.findById(req.params.id);
    
    if (!event) {
      return res.status(404).send({ error: 'Event not found' });
    }
    
    // Check ownership
    if (event.hostId.toString() !== req.user._id.toString()) {
      return res.status(403).send({ error: 'You can only delete your own events' });
    }
    
    await Event.findByIdAndDelete(req.params.id);
    res.send({ message: 'Event deleted successfully' });
  } catch (error) {
    res.status(500).send({ error: error.message });
  }
});

// Get events by location (within radius)
app.get('/api/events/nearby/:lat/:lng/:radius', async (req, res) => {
  try {
    const { lat, lng, radius } = req.params;
    
    // Convert radius from km to meters for MongoDB
    const radiusInMeters = parseFloat(radius) * 1000;
    
    const events = await Event.find({
      date: { $gte: new Date() },
      'location.coordinates': {
        $near: {
          $geometry: {
            type: 'Point',
            coordinates: [parseFloat(lng), parseFloat(lat)] // GeoJSON uses [lng, lat]
          },
          $maxDistance: radiusInMeters
        }
      }
    }).populate('hostId', 'email');
    
    // Transform location data for response
    const transformedEvents = events.map(event => {
      const transformed = event.toObject();
      transformed.location = {
        address: event.location.address,
        lat: event.location.coordinates.coordinates[1],
        lng: event.location.coordinates.coordinates[0]
      };
      return transformed;
    });
    
    res.send(transformedEvents);
  } catch (error) {
    res.status(500).send({ error: error.message });
  }
});

// Helper function for distance calculation
function getDistance(lat1, lon1, lat2, lon2) {
  const R = 6371; // Radius of Earth in kilometers
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a = 
    Math.sin(dLat/2) * Math.sin(dLat/2) +
    Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
    Math.sin(dLon/2) * Math.sin(dLon/2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
  const d = R * c; // Distance in kilometers
  return d;
}

// Get host's events
app.get('/api/events/my-events', authMiddleware, hostMiddleware, async (req, res) => {
  try {
    const events = await Event.find({ hostId: req.user._id })
      .sort({ date: -1 });
    
    // Transform location data for response
    const transformedEvents = events.map(event => {
      const transformed = event.toObject();
      return transformEventLocation(transformed);
    });
    
    res.send(transformedEvents);
  } catch (error) {
    res.status(500).send({ error: error.message });
  }
});

// User profile
app.get('/api/users/profile', authMiddleware, async (req, res) => {
  res.send({
    id: req.user._id,
    email: req.user.email,
    role: req.user.role
  });
});

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});