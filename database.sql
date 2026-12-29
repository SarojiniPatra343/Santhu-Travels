CREATE DATABASE IF NOT EXISTS santhu_travels CHARACTER SET utf8mb4;
USE santhu_travels;

CREATE TABLE IF NOT EXISTS bookings (
  id INT AUTO_INCREMENT PRIMARY KEY,
  service VARCHAR(30) NOT NULL,
  name VARCHAR(100) NOT NULL,
  mobile VARCHAR(15) NOT NULL,
  pickup VARCHAR(100) NOT NULL,
  drop_place VARCHAR(100) NOT NULL,
  travel_date DATE NOT NULL,
  passengers INT NOT NULL DEFAULT 1,
  driver VARCHAR(100) NOT NULL DEFAULT '',
  status VARCHAR(20) NOT NULL DEFAULT 'New',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Driver onboarding/offboarding register. Inactive records are retained as history.
CREATE TABLE IF NOT EXISTS drivers (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  mobile VARCHAR(15) NOT NULL,
  licence_number VARCHAR(50) NOT NULL UNIQUE,
  address VARCHAR(255) NOT NULL DEFAULT '',
  employment_status ENUM('Active','Inactive') NOT NULL DEFAULT 'Active',
  joined_on DATE NOT NULL DEFAULT (CURRENT_DATE),
  offboarded_on DATE NULL,
  offboarding_reason VARCHAR(250) NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_drivers_status (employment_status)
);
