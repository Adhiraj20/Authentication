const express=require("express");
const authController = require('../controllers/authController');
const {identifier} = require('../middlewares/identification');
const router = express.Router();

router.post('/signup',authController.signup);
router.post('/signin',authController.signin);
router.post('/signout',identifier,authController.signout);

router.patch('/sendOtp',identifier,authController.sendVerificationCode);
router.patch('/verifyOtp',identifier,authController.verifyOtp);
router.patch('/changePassword',identifier,authController.changePassword);
router.patch('/sendFPOtp',authController.sendForgotPasswordCode);
router.patch('/verifyFPOtp',authController.verifyForgotPasswordCode);

module.exports=router;