package com.shop;

import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class Repo {
    private Connection conn;

    public void handle(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        this.byName(name);
        int id = Integer.parseInt(request.getParameter("id"));
        byId(id);
        StringBuilder sb = new StringBuilder("SELECT * FROM items WHERE tag = '");
        sb.append(request.getParameter("tag"));
        sb.append("'");
        Statement stmt = conn.createStatement();
        stmt.executeQuery(sb.toString());
    }

    private void byName(String name) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM items WHERE name = '" + name + "'");
    }

    private void byId(int id) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM items WHERE id = " + id);
    }
}
