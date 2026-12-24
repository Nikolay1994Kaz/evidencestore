drop table if exists customer_notes, payments, order_items, orders, products, customers, tx_log cascade;
create table customers(id serial primary key, name text not null, phone text, city text, last_seen timestamptz, visits int not null default 0);
create table products(id serial primary key, name text not null, price numeric(12,2) not null, stock int not null);
create table orders(id bigserial primary key, customer_id int not null references customers, status text not null, total numeric(12,2) not null, created timestamptz not null default now());
create index on orders(customer_id);
create table order_items(id bigserial primary key, order_id bigint not null references orders, product_id int not null references products, qty int not null, price numeric(12,2) not null);
create index on order_items(order_id);
create table payments(id bigserial primary key, order_id bigint not null references orders, amount numeric(12,2) not null, at timestamptz not null default now());
create table customer_notes(id bigserial primary key, customer_id int not null references customers, agent text not null, n text not null unique, body text);
-- Правда о нагрузке приложения: каждая его транзакция пишет сюда свой номер и
-- число изменений в таблицах под наблюдением. Сама таблица — вне наблюдения.
create table tx_log(id bigserial primary key, xid xid8 not null default pg_current_xact_id(), at timestamptz not null default clock_timestamp(), src text not null, changes int not null);
insert into customers(name, phone, city) select 'Клиент ' || i, '+7701' || lpad(i::text, 7, '0'), (array['Алматы','Астана','Караганда','Шымкент'])[1 + i % 4] from generate_series(1, 50000) i;
insert into products(name, price, stock) select 'Товар ' || i, 100 + i, 10000000 from generate_series(1, 5000) i;
insert into orders(customer_id, status, total) select 1 + i % 50000, 'new', 100 from generate_series(1, 50000) i;
revoke create on schema public from public;
vacuum analyze;
