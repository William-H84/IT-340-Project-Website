// database.js

const mysql = require("mysql2/promise");

// Check that the database password is configured
if (!process.env.DB_PASSWORD) {
    throw new Error("DB_PASSWORD environment variable is missing.");
}

// Create a connection pool for the Walstore database
const pool = mysql.createPool({
    host: "192.168.141.30",
    user: "walstore_app",
    password: process.env.DB_PASSWORD,
    database: "walstore",
    port: 3306,

    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Make the connection pool available to other files
module.exports = pool;
