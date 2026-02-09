import Otp from "../models/otp.model.js";
import crypto from "crypto";

import User from "../models/user.model.js";
import bcrypt from "bcryptjs";

import { generateOTP } from "../services/otp.service.js";
import { signupSchema } from "../validation/auth.validation.js";
// import { generateAccessToken } from "../services/token.service.js";

import RefreshToken from "../models/refreshToken.model.js";
import {
  generateAccessToken,
  generateRefreshToken,
} from "../services/token.service.js";

export const signup = async (req, res, next) => {
  try {
    const { error } = signupSchema.validate(req.body);
    if (error) return res.status(400).json({ error: error.details[0].message });

    const { name, email, password } = req.body;

    const exist = await User.findOne({ email });
    if (exist)
      return res.status(409).json({ error: "Email already registered" });

    const hash = await bcrypt.hash(password, 10);

    const user = await User.create({ name, email, passwordHash: hash });

    const otp = await generateOTP(email, "SIGNUP");

    console.log(`OTP for ${email}:`, otp); // For testing purposes

    res.status(201).json({
      message: "Signup successful. OTP sent.",
      userId: user._id,
      verificationRequired: true,
    });
  } catch (err) {
    next(err);
  }
};

export const verifyOtp = async (req, res) => {
  try {
    const { email, otp } = req.body;

    const record = await Otp.findOne({
      email,
      type: "SIGNUP",
      verifiedAt: null,
    });

    if (!record) return res.status(400).json({ message: "OTP not found" });

    if (record.expiresAt < new Date())
      return res.status(400).json({ message: "OTP expired" });

    const hash = crypto.createHash("sha256").update(otp).digest("hex");

    if (hash !== record.otpHash)
      return res.status(401).json({ message: "Invalid OTP" });

    record.verifiedAt = new Date();
    await record.save();

    await User.updateOne({ email }, { isVerified: true });

    res.json({ message: "OTP verified successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
};

export const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });

    if (!user) return res.status(401).json({ message: "Invalid credentials" });

    if (!user.isVerified)
      return res.status(403).json({ message: "Account not verified" });

    const match = await bcrypt.compare(password, user.passwordHash);

    if (!match) return res.status(401).json({ message: "Invalid credentials" });

    //  Generate tokens
    const accessToken = generateAccessToken(user._id);
    const refreshToken = generateRefreshToken();

    // Store refresh token in DB
    await RefreshToken.create({
      userId: user._id,
      token: refreshToken,
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
    });

    res.json({
      accessToken,
      refreshToken,
      expiresIn: 900,
      user: {
        id: user._id,
        email: user.email,
      },
    });
  } catch (err) {
    console.log("LOGIN ERROR:", err);
    res.status(500).json({ message: "Server error" });
  }
};

export const me = async (req, res) => {
  const user = await User.findById(req.user.userId).select("-passwordHash");

  res.json(user);
};

export const refresh = async (req, res) => {
  try {
    const { refreshToken } = req.body;

    const tokenDoc = await RefreshToken.findOne({ token: refreshToken });

    if (!tokenDoc || tokenDoc.revokedAt)
      return res.status(401).json({ message: "Invalid refresh token" });

    if (tokenDoc.expiresAt < new Date())
      return res.status(401).json({ message: "Refresh token expired" });

    const accessToken = generateAccessToken(tokenDoc.userId);

    res.json({
      accessToken,
      expiresIn: 900,
    });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
};

export const logout = async (req, res) => {
  try {
    const { refreshToken } = req.body;

    const tokenDoc = await RefreshToken.findOne({ token: refreshToken });

    if (!tokenDoc)
      return res.status(200).json({ message: "Logged out successfully" });

    tokenDoc.revokedAt = new Date();
    await tokenDoc.save();

    res.json({ message: "Logged out successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
};

export const forgotPassword = async (req, res) => {
  try {
    const { email } = req.body;

    const user = await User.findOne({ email });

    if (user) {
      const otp = await generateOTP(email, "PASSWORD_RESET");

      console.log(`Password Reset OTP for ${email}:`, otp);
    }

    // Always same response
    res.json({
      message: "If the account exists, an OTP has been sent.",
    });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
};

export const resetPassword = async (req, res) => {
  try {
    const { email, otp, newPassword } = req.body;

    const record = await Otp.findOne({
      email,
      type: "PASSWORD_RESET",
      verifiedAt: null,
    }).sort({ createdAt: -1 });

    if (!record) return res.status(400).json({ message: "OTP not found" });

    if (record.expiresAt < new Date())
      return res.status(400).json({ message: "OTP expired" });

    const hashOtp = crypto.createHash("sha256").update(otp).digest("hex");

    if (hashOtp !== record.otpHash)
      return res.status(401).json({ message: "Invalid OTP" });

    // OTP verified
    record.verifiedAt = new Date();
    await record.save();

    // Update password
    const passwordHash = await bcrypt.hash(newPassword, 10);

    const user = await User.findOneAndUpdate({ email }, { passwordHash });

    // Revoke old refresh tokens
    await RefreshToken.updateMany(
      { userId: user._id, revokedAt: null },
      { revokedAt: new Date() },
    );

    res.json({ message: "Password reset successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
};

export const changePassword = async (req, res) => {
  try {
    const userId = req.user.userId;
    const { currentPassword, newPassword } = req.body;

    const user = await User.findById(userId);
    if (!user) return res.status(404).json({ message: "User not found" });

    const isMatch = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!isMatch)
      return res.status(401).json({ message: "Current password is incorrect" });

    const newHash = await bcrypt.hash(newPassword, 10);
    user.passwordHash = newHash;
    user.passwordChangedAt = new Date();

    await user.save();

    // Revoke all refresh tokens
    await RefreshToken.updateMany(
      { userId: user._id, revokedAt: null },
      { revokedAt: new Date() },
    );

    res.json({ message: "Password changed successfully" });
  } catch (err) {
    console.log(err);
    res.status(500).json({ message: "Server error" });
  }
};
