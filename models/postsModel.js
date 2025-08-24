const { required } = require("joi");
const mongoose=require("mongoose");

const postSchema = mongoose.Schema({
    title:{
        required:[true,'Title is required'],
        type:String,
        trim:true
    },
    description:{
        required:[true,'Description is required'],
        type:String,
        trim:true
    },
    userId:{
        type:mongoose.Schema.Types.ObjectId,
        ref:'User',
        required:true
    }
},
{
    timestamps:true
});
module.exports=mongoose.model("Post",postSchema);