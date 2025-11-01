// 1. 필요한 도구들을 불러옵니다.
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs'); 
const jwt = require('jsonwebtoken'); // ◀◀◀ [새로 추가됨]

// 2. express 앱 생성 및 설정
const app = express();
const port = 4000;
app.use(cors());
app.use(express.json());

// 3. (중요!) MongoDB 연결 및 JWT 비밀키
// ------------------------------------------------------------------
const MONGO_URI = "mongodb+srv://chlrjsdnl_db_user:rjsdnl951@cluster0.mmi636p.mongodb.net/?appName=Cluster0";

// ★★★★★ JWT 비밀키 (아무도 모르게 바꿔주세요) ★★★★★
const JWT_SECRET = "plab_basket_secret_key_12345"; // ◀◀◀ [새로 추가됨]
// ------------------------------------------------------------------

mongoose.connect(MONGO_URI)
  .then(() => console.log("🏀 MongoDB Atlas에 성공적으로 연결되었습니다!"))
  .catch(err => console.error("MongoDB 연결 실패:", err));

// 4. 데이터 '모델(Model)' 정의
// 4-1. Match 모델
const matchSchema = new mongoose.Schema({
  date: String,
  location: String,
  price: Number,
  current: { type: Number, default: 0 },
  total: Number
});
const Match = mongoose.model('Match', matchSchema);

// 4-2. User 모델
const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, default: 'user' } // ◀◀◀ [새로 추가!] 기본값은 'user'
});
const User = mongoose.model('User', userSchema);
// 4-3. (새로 추가!) 'Booking' 모델(설계도) 정의
// '예약 장부' 역할. User와 Match를 연결합니다.
const bookingSchema = new mongoose.Schema({
  // ref: 'User' -> 'User' 모델의 _id와 연결하라는 뜻
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  
  // ref: 'Match' -> 'Match' 모델의 _id와 연결하라는 뜻
  match: { type: mongoose.Schema.Types.ObjectId, ref: 'Match', required: true },
  
  createdAt: { type: Date, default: Date.now } // 예약 생성 날짜
});

// 예약은 '사용자 + 경기' 조합이 중복되면 안 됩니다.
bookingSchema.index({ user: 1, match: 1 }, { unique: true });

// 'Booking'라는 이름의 모델(테이블)을 생성합니다.
const Booking = mongoose.model('Booking', bookingSchema);

// --- 5. 모든 API ---

// 5-0. (새로 추가!) '인증 티켓 검사' 미들웨어 (보안 요원)
// ------------------------------------------------------------------
const authMiddleware = (req, res, next) => {
  // 1. 요청 헤더에서 'Authorization' 값을 찾습니다.
  //    (형태: "Bearer [토큰값]")
  const authHeader = req.header('Authorization');
  if (!authHeader) {
    return res.status(401).json({ message: "인증 토큰이 없습니다. (로그인 필요)" });
  }

  const token = authHeader.split(' ')[1]; // "Bearer " 부분을 잘라내고 토큰값만 추출
  if (!token) {
    return res.status(401).json({ message: "토큰 형식이 올바르지 않습니다." });
  }

  try {
    // 2. '인증 티켓(JWT)'이 유효한지 검사합니다. (비밀키 사용)
    const decoded = jwt.verify(token, JWT_SECRET);
    
    // 3. (검사 통과!) 토큰 안의 사용자 정보(decoded)를 
    //    req 객체에 'user'라는 이름으로 저장합니다.
    req.user = decoded; 
    
    // 4. 다음 단계(API 본체)로 통과시킵니다.
    next(); 

  } catch (err) {
    // 3. (검사 실패!) 토큰이 위조되었거나 만료됨
    res.status(401).json({ message: "유효하지 않은 토큰입니다." });
  }
};
// ------------------------------------------------------------------

// 5-0. '회원가입' API (POST /api/users/register)
app.post('/api/users/register', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: "이메일과 비밀번호를 모두 입력해주세요." });
    
    const existingUser = await User.findOne({ email: email });
    if (existingUser) return res.status(400).json({ message: "이미 사용 중인 이메일입니다." });

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    const user = new User({ email, password: hashedPassword });
    const savedUser = await user.save();
    
    console.log("새 회원이 가입했습니다:", savedUser);
    res.status(201).json({ _id: savedUser._id, email: savedUser.email });

  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// 5-0-1. '로그인' API (POST /api/users/login) (◀◀◀ [새로 추가됨])
app.post('/api/users/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: "이메일과 비밀번호를 모두 입력해주세요." });

    // 1. 이메일로 사용자 찾기
    const user = await User.findOne({ email: email });
    if (!user) return res.status(400).json({ message: "존재하지 않는 이메일입니다." });

    // 2. 비밀번호 비교
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: "비밀번호가 일치하지 않습니다." });

    // 3. (로그인 성공!) JWT 발급
    const token = jwt.sign(
      { userId: user._id, email: user.email, role: user.role }, // ◀◀◀ role 추가
      JWT_SECRET,
      { expiresIn: '1d' }
    );

    console.log("로그인 성공:", user.email, "(Role:", user.role, ")");

   // 4. 응답 (◀◀◀ 'role' 추가)
    res.status(200).json({
      token: token,
      user: { 
        _id: user._id, 
        email: user.email, 
        role: user.role // ◀◀◀ role 추가
      }
    });

  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});


// 5-1. '경기 목록' API (GET)
app.get('/api/matches', async (req, res) => {
  try {
    const matches = await Match.find();
    res.json(matches);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// 5-2. '새 경기 등록' API (POST)
app.post('/api/matches', authMiddleware, async (req, res) => {
  const newMatchData = req.body;
  const match = new Match(newMatchData);
  try {
    const savedMatch = await match.save();
    console.log("새 경기가 DB에 등록되었습니다:", savedMatch);
    res.status(201).json(savedMatch);
  } catch (err) {
    res.status(400).json({ message: err.message });
  }
});

// 5-3. '경기 신청' API (POST) - (◀◀◀ [대대적 수정됨])
// ------------------------------------------------------------------
// ▼▼▼ 'authMiddleware'가 여기에 추가됨 ▼▼▼
app.post('/api/matches/:id/apply', authMiddleware, async (req, res) => {
// ------------------------------------------------------------------
  try {
    const matchId = req.params.id; // 신청할 경기 ID
    
    // 1. (보안) 보안 요원(authMiddleware)이 저장해 준 '신청자' ID
    const userId = req.user.userId; 

    // 2. 경기를 찾습니다.
    const match = await Match.findById(matchId);
    if (!match) {
      return res.status(404).json({ message: "경기를 찾을 수 없습니다." });
    }
    
    // 3. (로직 변경) 마감 확인 (기존 로직)
    if (match.current >= match.total) {
      return res.status(400).json({ message: "이미 마감된 경기입니다." });
    }

    // 4. (로직 추가) '중복 신청' 확인
    // Booking 장부에서 "이 유저"가 "이 경기"를 신청한 내역이 있는지 찾습니다.
    const existingBooking = await Booking.findOne({ user: userId, match: matchId });
    if (existingBooking) {
      return res.status(400).json({ message: "이미 신청한 경기입니다." });
    }

    // 5. (로직 유지) 인원 1 증가 및 경기 정보 업데이트
    match.current += 1;
    const updatedMatch = await match.save();
    
    // 6. (로직 추가) '예약 장부(Booking)'에 기록
    const booking = new Booking({
      user: userId,
      match: matchId
    });
    await booking.save(); // DB에 새 예약 내역 저장

    console.log("경기 신청 완료 (DB 업데이트 및 예약 기록):", updatedMatch);
    res.status(200).json(updatedMatch); // 성공 응답 (기존과 동일)
    
  } catch (err) {
    console.error("경기 신청 에러:", err); // 에러 로그 추가
    res.status(500).json({ message: err.message });
  }
});

// 5-4. (새로 추가!) '내 예약 목록' API (GET)
// ------------------------------------------------------------------
// ▼▼▼ 'authMiddleware'로 로그인한 사용자만 접근 가능 ▼▼▼
app.get('/api/my-bookings', authMiddleware, async (req, res) => {
  try {
    // 1. 보안 요원이 저장해 준 '신청자' ID
    const userId = req.user.userId;

    // 2. Booking DB에서 해당 유저의 모든 예약을 찾습니다.
    const bookings = await Booking.find({ user: userId })
      .populate('match'); // ◀◀◀ (핵심!) 'match' 필드를 실제 경기 정보로 채워줍니다.

    console.log(`[${userId}] 사용자의 예약 목록 조회:`, bookings.length, "건");
    
    // 3. 찾은 예약 목록을 응답으로 보냅니다.
    res.status(200).json(bookings);

  } catch (err) {
    console.error("내 예약 목록 조회 에러:", err);
    res.status(500).json({ message: err.message });
  }
});

// 5-5. (새로 추가!) '예약 취소' API (DELETE)
// ------------------------------------------------------------------
// ▼▼▼ 'authMiddleware'로 로그인한 사용자만 접근 가능 ▼▼▼
app.delete('/api/bookings/:id', authMiddleware, async (req, res) => {
  try {
    const bookingId = req.params.id; // 취소할 예약의 ID
    const userId = req.user.userId;    // 로그인한 사용자 ID

    // 1. (핵심!) "이 사용자(user)"가 "이 예약(bookingId)"을 한 게 맞는지
    //    확인하면서 Booking DB에서 해당 예약을 찾아 삭제합니다.
    const booking = await Booking.findOneAndDelete({ _id: bookingId, user: userId });

    if (!booking) {
      // 'booking'이 null이면, 예약이 없거나 본인 예약이 아님
      return res.status(404).json({ message: "예약 내역을 찾을 수 없거나 취소 권한이 없습니다." });
    }

    // 2. 예약이 성공적으로 삭제되었으면,
    //    (booking.match 에는 해당 경기의 ID가 들어있습니다)
    //    Match DB로 가서 해당 경기의 'current' 인원을 1 감소시킵니다.
    await Match.updateOne(
      { _id: booking.match },
      { $inc: { current: -1 } } // $inc: { current: -1 } -> current 필드를 1 감소시킴
    );

    console.log("예약 취소 완료 (Booking 삭제, Match 인원 -1):", bookingId);
    
    // 3. 성공 응답
    res.status(200).json({ message: "예약이 성공적으로 취소되었습니다." });

  } catch (err) {
    console.error("예약 취소 에러:", err);
    res.status(500).json({ message: err.message });
  }
});

// 6. 서버 실행
app.listen(port, () => {
  console.log(`🏀 플랩바스켓 백엔드 서버가 http://localhost:${port} 에서 실행 중입니다.`);
});