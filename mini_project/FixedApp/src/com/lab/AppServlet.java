package com.lab;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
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
            PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
            ps.setString(1, name);
            ResultSet rs = ps.executeQuery();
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
        String safe = escapeHtml(name);
        response.getWriter().println("<h1>Bonjour " + safe + "</h1>");
    }

    public static String escapeHtml(String input) {
        if (input == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(input.length() * 2);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '<': out.append("&lt;"); break;
                case '>': out.append("&gt;"); break;
                case '&': out.append("&amp;"); break;
                case '"': out.append("&quot;"); break;
                case 39: out.append("&#x27;"); break;
                default: out.append(c);
            }
        }
        return out.toString();
    }
}
