package com.lab;

import java.io.IOException;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class AppServlet extends HttpServlet {

    private Connection conn;

    public void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String action = request.getParameter("action");
        if ("search".equals(action)) {
            searchUser(request, response);
        } else {
            greetUser(request, response);
        }
    }

    public void searchUser(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        try {
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
            if (rs.next()) {
                response.getWriter().println("Utilisateur trouve : " + rs.getString("email"));
            } else {
                response.getWriter().println("Aucun utilisateur");
            }
        } catch (SQLException e) {
            response.getWriter().println("Erreur SQL");
        }
    }

    public void greetUser(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        response.getWriter().println("<h1>Bonjour " + name + "</h1>");
    }
}
