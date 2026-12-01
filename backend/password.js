// password.js

const crypto = require("crypto");
const { promisify } = require("util");

const scrypt = promisify(crypto.scrypt);

// Generate a password hash and a unique salt
async function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString("hex");

    const hash = await scrypt(password, salt, 64);

    return {
        salt: salt,
        hash: hash.toString("hex")
    };
}

// Verify a password against its stored hash and salt
async function verifyPassword(password, storedHash, storedSalt) {
    if (
        typeof password !== "string" ||
        typeof storedHash !== "string" ||
        typeof storedSalt !== "string" ||
        !/^[0-9a-f]{128}$/i.test(storedHash) ||
        !/^[0-9a-f]{32}$/i.test(storedSalt)
    ) {
        return false;
    }

    const hash = await scrypt(password, storedSalt, 64);

    const storedHashBuffer = Buffer.from(storedHash, "hex");

    return crypto.timingSafeEqual(hash, storedHashBuffer);
}

// Make the functions available to other backend files
module.exports = {
    hashPassword,
    verifyPassword
};
