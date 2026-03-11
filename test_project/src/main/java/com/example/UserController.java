package com.example;

import org.springframework.web.bind.annotation.*;
import javax.servlet.http.HttpServletRequest;
import java.sql.*;

@RestController
@RequestMapping("/api/users")
public class UserController {

    private Connection conn;

    @GetMapping("/{id}")
    public String getUser(@PathVariable String id) {
        // SQL Injection vulnerability
        String query = "SELECT * FROM users WHERE id = '" + id + "'";
        try {
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(query);
            return "User found";
        } catch (SQLException e) {
            return "Error";
        }
    }

    @PostMapping("/search")
    public String searchUsers(@RequestParam String name, HttpServletRequest request) {
        // SQL Injection vulnerability
        String sql = "SELECT * FROM users WHERE name LIKE '%" + name + "%'";
        try {
            Statement stmt = conn.createStatement();
            stmt.executeQuery(sql);
            return "Search completed";
        } catch (SQLException e) {
            return "Error";
        }
    }

    @GetMapping("/execute")
    public String executeCommand(@RequestParam String cmd) {
        // Command Injection vulnerability
        try {
            Runtime.getRuntime().exec("ls " + cmd);
            return "Executed";
        } catch (Exception e) {
            return "Error";
        }
    }

    @GetMapping("/file")
    public String readFile(@RequestParam String filename) {
        // Path Traversal vulnerability
        try {
            java.io.FileInputStream fis = new java.io.FileInputStream("/uploads/" + filename);
            return "File read";
        } catch (Exception e) {
            return "Error";
        }
    }

    @PostMapping("/update")
    public String updateUser(@RequestBody String data) {
        // Safe - uses parameterized query (simulated)
        return "User updated safely";
    }
}
