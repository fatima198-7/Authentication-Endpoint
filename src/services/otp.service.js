import crypto from "crypto";
import Otp from "../models/otp.model.js";

export const generateOTP = async (email, type) => {
  const otp = Math.floor(100000 + Math.random() * 900000).toString();

  const hash = crypto.createHash("sha256").update(otp).digest("hex");

  await Otp.create({
    email,
    otpHash: hash,
    type,
    expiresAt: new Date(Date.now() + 5 * 60 * 1000),
  });

  return otp;
};
