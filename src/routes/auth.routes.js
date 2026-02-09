import express from "express";
import {
  signup,
  verifyOtp,
  login,
  me,
  refresh,
  logout,
  forgotPassword,
  resetPassword,
  changePassword,
} from "../controllers/auth.controller.js";

import authMiddleware from "../middleware/auth.middleware.js";

const router = express.Router();

router.post("/signup", signup);
router.post("/verify-otp", verifyOtp);
router.post("/login", login);
router.post("/refresh", refresh);
router.post("/logout", logout);
router.post("/forgot-password", forgotPassword);
router.post("/reset-password", resetPassword);
router.post("/change-password", authMiddleware, changePassword);

router.get("/me", authMiddleware, me);

export default router;
