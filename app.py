from flask import Flask, jsonify, request, make_response
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from werkzeug.security import generate_password_hash, check_password_hash
import uuid
import jwt
import datetime
from functools import wraps

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///forum.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
migrate = Migrate(app, db)

# 数据库模型
class User(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    last_login = db.Column(db.DateTime)
    is_admin = db.Column(db.Boolean, default=False)
    
    threads = db.relationship('Thread', backref='author', lazy=True)
    replies = db.relationship('Reply', backref='author', lazy=True)

class Section(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    description = db.Column(db.String(200))
    icon = db.Column(db.String(50))
    color = db.Column(db.String(20))
    
    subforums = db.relationship('Subforum', backref='section', lazy=True)

class Subforum(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(200))
    icon = db.Column(db.String(50))
    section_id = db.Column(db.Integer, db.ForeignKey('section.id'), nullable=False)
    
    threads = db.relationship('Thread', backref='subforum', lazy=True)

class Thread(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)
    views = db.Column(db.Integer, default=0)
    subforum_id = db.Column(db.Integer, db.ForeignKey('subforum.id'), nullable=False)
    user_id = db.Column(db.String(36), db.ForeignKey('user.id'), nullable=False)
    
    replies = db.relationship('Reply', backref='thread', lazy=True)

class Reply(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    thread_id = db.Column(db.Integer, db.ForeignKey('thread.id'), nullable=False)
    user_id = db.Column(db.String(36), db.ForeignKey('user.id'), nullable=False)

# 认证装饰器
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        
        if 'x-access-token' in request.headers:
            token = request.headers['x-access-token']
        
        if not token:
            return jsonify({'message': 'Token is missing!'}), 401
            
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user = User.query.filter_by(id=data['user_id']).first()
        except:
            return jsonify({'message': 'Token is invalid!'}), 401
            
        return f(current_user, *args, **kwargs)
        
    return decorated

# 用户注册
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()
    
    # 验证数据
    if not data or not data.get('username') or not data.get('password') or not data.get('email'):
        return jsonify({'message': 'Missing required fields!'}), 400
    
    # 检查用户名是否已存在
    if User.query.filter_by(username=data['username']).first():
        return jsonify({'message': 'Username already exists!'}), 400
        
    # 检查邮箱是否已存在
    if User.query.filter_by(email=data['email']).first():
        return jsonify({'message': 'Email already exists!'}), 400
        
    # 创建新用户
    hashed_password = generate_password_hash(data['password'], method='sha256')
    new_user = User(
        username=data['username'],
        password=hashed_password,
        email=data['email']
    )
    
    db.session.add(new_user)
    db.session.commit()
    
    return jsonify({'message': 'User registered successfully!'}), 201

# 用户登录
@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'message': 'Missing username or password!'}), 400
        
    user = User.query.filter_by(username=data['username']).first()
    
    if not user:
        return jsonify({'message': 'User not found!'}), 404
        
    if check_password_hash(user.password, data['password']):
        # 更新最后登录时间
        user.last_login = datetime.datetime.utcnow()
        db.session.commit()
        
        # 生成JWT令牌
        token = jwt.encode({
            'user_id': user.id,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(days=7)
        }, app.config['SECRET_KEY'], algorithm="HS256")
        
        return jsonify({
            'token': token,
            'user_id': user.id,
            'username': user.username,
            'is_admin': user.is_admin
        }), 200
        
    return jsonify({'message': 'Invalid password!'}), 401

# 获取论坛分区
@app.route('/api/sections', methods=['GET'])
def get_sections():
    sections = Section.query.all()
    
    result = []
    for section in sections:
        section_data = {
            'id': section.id,
            'name': section.name,
            'description': section.description,
            'icon': section.icon,
            'color': section.color,
            'subforums': []
        }
        
        for subforum in section.subforums:
            thread_count = Thread.query.filter_by(subforum_id=subforum.id).count()
            
            subforum_data = {
                'id': subforum.id,
                'name': subforum.name,
                'description': subforum.description,
                'icon': subforum.icon,
                'thread_count': thread_count
            }
            section_data['subforums'].append(subforum_data)
        
        result.append(section_data)
    
    return jsonify(result), 200

# 获取子论坛帖子
@app.route('/api/subforum/<int:subforum_id>/threads', methods=['GET'])
def get_subforum_threads(subforum_id):
    page = request.args.get('page', 1, type=int)
    per_page = 20
    
    # 获取子论坛信息
    subforum = Subforum.query.get_or_404(subforum_id)
    
    # 分页查询帖子
    threads = Thread.query.filter_by(subforum_id=subforum_id)\
        .order_by(Thread.updated_at.desc())\
        .paginate(page=page, per_page=per_page, error_out=False)
    
    result = {
        'subforum': {
            'id': subforum.id,
            'name': subforum.name,
            'description': subforum.description,
            'icon': subforum.icon
        },
        'threads': [],
        'total_pages': threads.pages,
        'current_page': page
    }
    
    for thread in threads.items:
        reply_count = Reply.query.filter_by(thread_id=thread.id).count()
        last_reply = Reply.query.filter_by(thread_id=thread.id)\
            .order_by(Reply.created_at.desc()).first()
        
        thread_data = {
            'id': thread.id,
            'title': thread.title,
            'created_at': thread.created_at.isoformat(),
            'updated_at': thread.updated_at.isoformat(),
            'views': thread.views,
            'author': {
                'id': thread.user_id,
                'username': thread.author.username
            },
            'reply_count': reply_count
        }
        
        if last_reply:
            thread_data['last_reply'] = {
                'created_at': last_reply.created_at.isoformat(),
                'author': {
                    'id': last_reply.user_id,
                    'username': last_reply.author.username
                }
            }
        
        result['threads'].append(thread_data)
    
    return jsonify(result), 200

# 创建新帖子
@app.route('/api/thread', methods=['POST'])
@token_required
def create_thread(current_user):
    data = request.get_json()
    
    if not data or not data.get('title') or not data.get('content') or not data.get('subforum_id'):
        return jsonify({'message': 'Missing required fields!'}), 400
        
    subforum = Subforum.query.get(data['subforum_id'])
    if not subforum:
        return jsonify({'message': 'Subforum not found!'}), 404
        
    new_thread = Thread(
        title=data['title'],
        content=data['content'],
        subforum_id=data['subforum_id'],
        user_id=current_user.id
    )
    
    db.session.add(new_thread)
    db.session.commit()
    
    return jsonify({'message': 'Thread created successfully!', 'thread_id': new_thread.id}), 201

# 获取帖子详情
@app.route('/api/thread/<int:thread_id>', methods=['GET'])
def get_thread(thread_id):
    thread = Thread.query.get_or_404(thread_id)
    
    # 增加浏览量
    thread.views += 1
    db.session.commit()
    
    # 获取回复
    replies = Reply.query.filter_by(thread_id=thread_id)\
        .order_by(Reply.created_at.asc())\
        .all()
    
    thread_data = {
        'id': thread.id,
        'title': thread.title,
        'content': thread.content,
        'created_at': thread.created_at.isoformat(),
        'updated_at': thread.updated_at.isoformat(),
        'views': thread.views,
        'author': {
            'id': thread.user_id,
            'username': thread.author.username
        },
        'subforum': {
            'id': thread.subforum.id,
            'name': thread.subforum.name
        },
        'replies': []
    }
    
    for reply in replies:
        reply_data = {
            'id': reply.id,
            'content': reply.content,
            'created_at': reply.created_at.isoformat(),
            'author': {
                'id': reply.user_id,
                'username': reply.author.username
            }
        }
        thread_data['replies'].append(reply_data)
    
    return jsonify(thread_data), 200

# 创建回复
@app.route('/api/thread/<int:thread_id>/reply', methods=['POST'])
@token_required
def create_reply(current_user, thread_id):
    data = request.get_json()
    
    if not data or not data.get('content'):
        return jsonify({'message': 'Missing content!'}), 400
        
    thread = Thread.query.get_or_404(thread_id)
    
    new_reply = Reply(
        content=data['content'],
        thread_id=thread_id,
        user_id=current_user.id
    )
    
    # 更新帖子的最后更新时间
    thread.updated_at = datetime.datetime.utcnow()
    
    db.session.add(new_reply)
    db.session.commit()
    
    return jsonify({'message': 'Reply created successfully!'}), 201

# 获取论坛统计信息
@app.route('/api/stats', methods=['GET'])
def get_stats():
    user_count = User.query.count()
    thread_count = Thread.query.count()
    reply_count = Reply.query.count()
    
    return jsonify({
        'user_count': user_count,
        'thread_count': thread_count,
        'reply_count': reply_count
    }), 200

# 初始化数据库（仅开发使用）
@app.route('/api/init-db', methods=['GET'])
def init_db():
    # 删除所有表
    db.drop_all()
    # 创建所有表
    db.create_all()
    
    # 添加示例数据
    # 创建分区
    sections = [
        Section(name="科技分区", description="探索科技前沿，分享创新成果", icon="fa-microchip", color="#3498db"),
        Section(name="游戏分区", description="游戏评测、攻略分享、联机交流", icon="fa-gamepad", color="#e74c3c"),
        Section(name="学术分区", description="学术交流、资源共享、科研探讨", icon="fa-graduation-cap", color="#9b59b6"),
        Section(name="生活分区", description="分享生活点滴，交流兴趣爱好", icon="fa-home", color="#2ecc71")
    ]
    
    for section in sections:
        db.session.add(section)
    
    db.session.commit()
    
    # 添加子论坛
    subforums = [
        # 科技分区
        {"name": "人工智能与机器学习", "description": "", "icon": "fa-laptop-code", "section_id": 1},
        {"name": "智能手机与移动设备", "description": "", "icon": "fa-mobile-alt", "section_id": 1},
        {"name": "云计算与大数据", "description": "", "icon": "fa-server", "section_id": 1},
        {"name": "编程与开发", "description": "", "icon": "fa-code", "section_id": 1},
        
        # 游戏分区
        {"name": "PC游戏讨论", "description": "", "icon": "fa-desktop", "section_id": 2},
        {"name": "主机游戏专区", "description": "", "icon": "fa-tv", "section_id": 2},
        {"name": "手游交流区", "description": "", "icon": "fa-mobile", "section_id": 2},
        {"name": "电竞赛事与战队", "description": "", "icon": "fa-users", "section_id": 2},
        
        # 学术分区
        {"name": "自然科学", "description": "", "icon": "fa-flask", "section_id": 3},
        {"name": "人文社科", "description": "", "icon": "fa-book", "section_id": 3},
        {"name": "工程技术", "description": "", "icon": "fa-calculator", "section_id": 3},
        {"name": "医学与生命科学", "description": "", "icon": "fa-heartbeat", "section_id": 3},
        
        # 生活分区
        {"name": "美食天地", "description": "", "icon": "fa-utensils", "section_id": 4},
        {"name": "旅行见闻", "description": "", "icon": "fa-plane", "section_id": 4},
        {"name": "健康与运动", "description": "", "icon": "fa-dumbbell", "section_id": 4},
        {"name": "影音娱乐", "description": "", "icon": "fa-music", "section_id": 4},
    ]
    
    for subforum in subforums:
        new_subforum = Subforum(**subforum)
        db.session.add(new_subforum)
    
    # 添加管理员用户
    admin = User(
        username="admin",
        password=generate_password_hash("admin123", method='sha256'),
        email="admin@forum.com",
        is_admin=True
    )
    db.session.add(admin)
    
    db.session.commit()
    
    return jsonify({'message': 'Database initialized successfully!'}), 200

if __name__ == '__main__':
    app.run(debug=True)