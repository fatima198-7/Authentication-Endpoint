import jwt from "jsonwebtoken";
import crypto from "crypto";

// Access Token
export const generateAccessToken = (userId) => {
  return jwt.sign({ userId }, process.env.JWT_SECRET, {
    expiresIn: "15m",
  });
};

// Refresh Token
export const generateRefreshToken = () => {
  return crypto.randomBytes(40).toString("hex");
};
