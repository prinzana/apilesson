const express = require('express');
const cors = require('cors');
require('dotenv').config();
const { createClient } = require('@supabase/supabase-js');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = process.env.PORT || 3002;

// MIDDLEWARE
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Initialize Supabase Client
const supabaseUrl = process.env.SUPABASE_URL;
const supabaseAnonKey = process.env.SUPABASE_ANON_KEY;
const supabase = (supabaseUrl && supabaseAnonKey) ? createClient(supabaseUrl, supabaseAnonKey) : null;

// DEBUG LOGGING
app.use((req, res, next) => {
    console.log(`[DEBUG] ${req.method} ${req.url}`);
    console.log(`[DEBUG] Content-Type: ${req.headers['content-type']}`);
    console.log(`[DEBUG] Body:`, req.body);
    next();
});

app.get('/', (req, res) => {
    res.json({ message: "Welcome to the Ride-Hailing API Lesson Service 🚕", status: "UP" });
});

/**
 * v1: Basic Auth
 */
app.post('/api/v1/ride-hailing/register', async (req, res) => {
    if (!req.body || Object.keys(req.body).length === 0) {
        return res.status(400).json({ error: "Empty request body. Please send JSON data." });
    }
    const { email, password, full_name } = req.body;

    if (!supabase) return res.status(503).json({ error: "Supabase not configured." });
    if (!email || !password || !full_name) return res.status(400).json({ error: "Missing required fields." });

    try {
        const password_hash = await bcrypt.hash(password, 10);
        const { data, error } = await supabase
            .from('ride_hailing_users')
            .insert([{ email, password_hash, full_name }])
            .select();

        if (error) throw error;
        res.status(201).json({ message: "User registered successfully (v1)", user: data[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/v1/ride-hailing/login', async (req, res) => {
    if (!req.body || Object.keys(req.body).length === 0) {
        return res.status(400).json({ error: "Empty request body." });
    }
    const { email, password } = req.body;

    if (!supabase) return res.status(503).json({ error: "Supabase not configured." });

    try {
        const { data: user, error } = await supabase
            .from('ride_hailing_users')
            .select('*')
            .eq('email', email)
            .single();

        if (error || !user) return res.status(401).json({ error: "Invalid credentials" });

        const isValid = await bcrypt.compare(password, user.password_hash);
        if (!isValid) return res.status(401).json({ error: "Invalid credentials" });

        res.json({ message: "Login successful (v1)", user: { email: user.email, full_name: user.full_name } });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/v1/ride-hailing/forgot-password', (req, res) => {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: "Email is required" });
    res.json({ message: "Password reset instructions sent to " + email });
});

app.post('/api/v1/ride-hailing/reset-password', async (req, res) => {
    const { email, newPassword } = req.body;
    if (!email || !newPassword) return res.status(400).json({ error: "Email and newPassword are required" });

    try {
        const password_hash = await bcrypt.hash(newPassword, 10);
        const { error } = await supabase
            .from('ride_hailing_users')
            .update({ password_hash })
            .eq('email', email);

        if (error) throw error;
        res.json({ message: "Password has been reset successfully (v1)" });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

/**
 * v2: Enhanced Auth (Breaking Changes demo)
 */
app.post('/api/v2/ride-hailing/register', async (req, res) => {
    if (!req.body || Object.keys(req.body).length === 0) {
        return res.status(400).json({ error: "Empty request body. Please send JSON data with Content-Type: application/json" });
    }
    const { email, password, full_name, phone_number } = req.body;

    if (!phone_number) {
        return res.status(400).json({
            error: "Breaking Change: phone_number is now mandatory in v2.",
            solution: "Please include 'phone_number' in your request body."
        });
    }

    try {
        const password_hash = await bcrypt.hash(password, 10);
        const { data, error } = await supabase
            .from('ride_hailing_users')
            .insert([{ email, password_hash, full_name, phone_number }])
            .select();

        if (error) throw error;
        res.status(201).json({ message: "User registered successfully (v2)", user: data[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/v2/ride-hailing/login', async (req, res) => {
    if (!req.body || Object.keys(req.body).length === 0) {
        return res.status(400).json({ error: "Empty request body." });
    }
    const { email, password } = req.body;

    try {
        const { data: user, error } = await supabase
            .from('ride_hailing_users')
            .select('*')
            .eq('email', email)
            .single();

        if (error || !user) return res.status(401).json({ error: "Invalid credentials" });

        const isValid = await bcrypt.compare(password, user.password_hash);
        if (!isValid) return res.status(401).json({ error: "Invalid credentials" });

        await supabase.from('ride_hailing_users').update({ updated_at: new Date() }).eq('id', user.id);

        res.json({
            message: "Login successful (v2)",
            user: {
                email: user.email,
                full_name: user.full_name,
                phone_number: user.phone_number,
                last_login: new Date().toISOString()
            }
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/v2/ride-hailing/forgot-password', (req, res) => {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: "Email is required" });
    res.json({ message: "Password reset instructions sent to " + email + " (v2)" });
});

app.post('/api/v2/ride-hailing/reset-password', async (req, res) => {
    const { email, newPassword } = req.body;
    if (!email || !newPassword) return res.status(400).json({ error: "Email and newPassword are required" });

    try {
        const password_hash = await bcrypt.hash(newPassword, 10);
        const { error } = await supabase
            .from('ride_hailing_users')
            .update({ password_hash })
            .eq('email', email);

        if (error) throw error;
        res.json({ message: "Password has been reset successfully (v2)" });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// Export the app for Vercel Serverless Functions
module.exports = app;

if (process.env.NODE_ENV !== 'production') {
    app.listen(PORT, () => {
        console.log(`🚀 Ride-Hailing API Service running on http://localhost:${PORT}`);
    });
}

