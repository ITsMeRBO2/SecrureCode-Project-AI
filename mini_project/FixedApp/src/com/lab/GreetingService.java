package com.lab;

public class GreetingService {

    public String greet(String name) {
        return "<h1>Bonjour " + escapeHtml(name) + "</h1>";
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
