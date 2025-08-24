const cookieParser = require("cookie-parser");
const express = require("express");
const cors = require("cors");
const  helmet  = require("helmet");
const mongoose = require("mongoose");

const authRouter = require('./routers/authRouter');

const app=express();
app.use(cors());
app.use(helmet());
app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({extended:true}));


mongoose.connect(process.env.MONGO_URI)
.then(()=>{
    console.log("Database Connected");
})
.catch((err)=>console.log(err));

app.use('/api/auth',authRouter);

app.get('/',(req,res)=>{
    res.json({message:"Hello from server"});
})

app.listen(process.env.PORT,()=>{
    console.log("Server started...");
});