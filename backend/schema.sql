create table users(id serial primary key,name text,email text unique,email_ok bool default false,phone text unique,phone_ok bool default false,created_at timestamptz default now());
create table otps(id serial primary key,target text,code_hash text,expires_at timestamptz,tries int default 0);
create table orders(id text primary key,user_id int references users(id),plan text,period text,amount int,status text default 'created',created_at timestamptz default now());
create table subs(user_id int primary key references users(id),plan text,ends_at timestamptz);
create table google_tokens(user_id int primary key references users(id),refresh_token text);
create table ai_usage(user_id int,day date,n int default 0,primary key(user_id,day));
