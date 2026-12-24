require("dotenv").config();
const express=require("express"), session=require("express-session"), helmet=require("helmet"), rateLimit=require("express-rate-limit"), bcrypt=require("bcryptjs"), multer=require("multer"), fs=require("fs"), path=require("path"), crypto=require("crypto");
const app=express(), PORT=process.env.PORT||3000, ROOT=__dirname;
const DATA=path.join(ROOT,"data"), USERS=path.join(DATA,"users.json"), CONTENT=path.join(DATA,"content.json"), UPLOADS=path.join(ROOT,"uploads");
for(const p of [DATA,UPLOADS]) fs.mkdirSync(p,{recursive:true});
const read=(p,def)=>{try{return JSON.parse(fs.readFileSync(p,"utf8"))}catch{return def}};
const write=(p,v)=>fs.writeFileSync(p,JSON.stringify(v,null,2));
let content=read(CONTENT,{stages:[],courses:[],library:[],quizzes:[],lessons:[]});
let users=read(USERS,[]);
if(process.env.ADMIN_EMAIL&&process.env.ADMIN_PASSWORD&&!users.some(u=>u.email===process.env.ADMIN_EMAIL.toLowerCase())){
 users.push({id:crypto.randomUUID(),name:"مدير المنصة",email:process.env.ADMIN_EMAIL.toLowerCase(),password:bcrypt.hashSync(process.env.ADMIN_PASSWORD,12),role:"admin",createdAt:new Date().toISOString()}); write(USERS,users);
}
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"2mb"}));
app.use(session({name:"cep.sid",secret:process.env.SESSION_SECRET||"development-only-change-this-secret",resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:8*60*60*1000}}));
app.use(["/data","/server.js","/package.json"],(req,res)=>res.sendStatus(404));
app.use(express.static(ROOT,{index:"index.html",dotfiles:"ignore"}));
const authLimiter=rateLimit({windowMs:15*60*1000,max:12,standardHeaders:true,legacyHeaders:false});
const requireUser=(req,res,next)=>req.session.user?next():res.status(401).json({error:"يجب تسجيل الدخول أولاً."});
const requireAdmin=(req,res,next)=>req.session.user?.role==="admin"?next():res.status(403).json({error:"هذه الصفحة متاحة للإدارة فقط."});
const requireUnlocked=(req,res,next)=>req.session.uploadUnlocked?next():res.status(423).json({error:"أدخل رمز لوحة الرفع أولاً."});
app.get("/api/health",(req,res)=>res.json({ok:true}));
app.get("/api/content",(req,res)=>res.json(Object.fromEntries(Object.entries(content).map(([k,v])=>[k,v.filter? v.filter(x=>x.published!==false):v]))));
app.get("/api/me",(req,res)=>res.json({user:req.session.user||null}));
app.post("/api/register",authLimiter,(req,res)=>{
 const {name,email,password}=req.body||{}; if(!name||!email||!/^.+@.+\..+$/.test(email)||!password||password.length<8)return res.status(400).json({error:"أدخل الاسم والبريد وكلمة مرور من 8 أحرف على الأقل."});
 if(users.some(u=>u.email===email.toLowerCase()))return res.status(409).json({error:"هذا البريد مسجل بالفعل."});
 const u={id:crypto.randomUUID(),name:String(name).slice(0,80),email:email.toLowerCase(),password:bcrypt.hashSync(password,12),role:"student",createdAt:new Date().toISOString()}; users.push(u);write(USERS,users);req.session.user={id:u.id,name:u.name,email:u.email,role:u.role};res.json({user:req.session.user});
});
app.post("/api/login",authLimiter,(req,res)=>{
 const {email,password}=req.body||{},u=users.find(x=>x.email===String(email||"").toLowerCase());
 if(!u||!bcrypt.compareSync(String(password||""),u.password))return res.status(401).json({error:"البريد الإلكتروني أو كلمة المرور غير صحيحة."});
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:"تعذر بدء الجلسة."});req.session.user={id:u.id,name:u.name,email:u.email,role:u.role};res.json({user:req.session.user});});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.post("/api/admin/unlock",requireAdmin,(req,res)=>{
 const code=String(req.body?.code||""),expected=String(process.env.UPLOAD_ACCESS_CODE||"");
 if(!expected||Buffer.byteLength(code)!==Buffer.byteLength(expected)||!crypto.timingSafeEqual(Buffer.from(code),Buffer.from(expected)))return res.status(401).json({error:"رمز الوصول غير صحيح أو غير مضبوط في إعدادات الخادم."});
 req.session.uploadUnlocked=true;res.json({ok:true});
});
app.get("/api/admin/summary",requireAdmin,requireUnlocked,(req,res)=>res.json({stages:content.stages.length,courses:content.courses.length,lessons:content.lessons.length,library:content.library.length,quizzes:content.quizzes.length}));
app.get("/api/admin/content",requireAdmin,requireUnlocked,(req,res)=>res.json(content));
const collections=["stages","courses","lessons","library","quizzes"];
app.post("/api/admin/content/:type",requireAdmin,requireUnlocked,(req,res)=>{
 const type=req.params.type;if(!collections.includes(type))return res.status(404).json({error:"نوع محتوى غير معروف."});
 const item={...req.body,id:crypto.randomUUID(),createdAt:new Date().toISOString()}; if(!item.title&&!item.name)return res.status(400).json({error:"أدخل عنواناً للمحتوى."});
 content[type].push(item);write(CONTENT,content);res.status(201).json({item});
});
app.put("/api/admin/content/:type/:id",requireAdmin,requireUnlocked,(req,res)=>{
 const arr=content[req.params.type];if(!collections.includes(req.params.type)||!arr)return res.status(404).json({error:"غير موجود."});
 const i=arr.findIndex(x=>x.id===req.params.id);if(i<0)return res.status(404).json({error:"المحتوى غير موجود."});
 arr[i]={...arr[i],...req.body,id:arr[i].id,updatedAt:new Date().toISOString()};write(CONTENT,content);res.json({item:arr[i]});
});
app.delete("/api/admin/content/:type/:id",requireAdmin,requireUnlocked,(req,res)=>{
 const type=req.params.type;if(!collections.includes(type))return res.status(404).json({error:"غير موجود."});
 const before=content[type].length;content[type]=content[type].filter(x=>x.id!==req.params.id);if(before===content[type].length)return res.status(404).json({error:"المحتوى غير موجود."});write(CONTENT,content);res.json({ok:true});
});
const storage=multer.diskStorage({destination:(req,file,cb)=>cb(null,UPLOADS),filename:(req,file,cb)=>cb(null,crypto.randomUUID()+path.extname(file.originalname).toLowerCase())});
const allowed=/\.(pdf|doc|docx|ppt|pptx|jpg|jpeg|png|webp|mp4|mp3|zip|txt|html|css|js)$/i;
const upload=multer({storage,limits:{fileSize:100*1024*1024},fileFilter:(req,file,cb)=>allowed.test(file.originalname)?cb(null,true):cb(new Error("نوع الملف غير مسموح."))});
app.post("/api/admin/upload",requireAdmin,requireUnlocked,upload.single("file"),(req,res)=>{if(!req.file)return res.status(400).json({error:"لم يتم اختيار ملف."});const ext=path.extname(req.file.originalname).slice(1).toUpperCase();
 const entry={id:crypto.randomUUID(),title:req.file.originalname,name:req.file.originalname,type:ext,url:"/uploads/"+req.file.filename,category:"ملفات مرفوعة",published:true,size:req.file.size,createdAt:new Date().toISOString()};
 content.library.push(entry);write(CONTENT,content);
 res.json({file:{name:req.file.originalname,url:entry.url,size:req.file.size,mime:req.file.mimetype}})});
app.use("/uploads",express.static(UPLOADS,{fallthrough:false}));
app.use((err,req,res,next)=>{console.error(err);res.status(err.status||400).json({error:err.message||"حدث خطأ غير متوقع."})});
app.listen(PORT,()=>console.log(`Computer Education Platform running at http://localhost:${PORT}`));
