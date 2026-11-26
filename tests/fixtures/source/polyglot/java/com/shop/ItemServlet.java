package com.shop;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;

public class ItemServlet {
    private JdbcTemplate jdbcTemplate;

    public void handle(HttpServletRequest request, Connection conn) throws Exception {
        String id = request.getParameter("id");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM items WHERE id = " + id);
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM items WHERE id = ?");
        ps.setString(1, id);
        ps.executeQuery();
        int n = Integer.parseInt(id);
        String label = String.valueOf(n);
        jdbcTemplate.queryForList(String.format("SELECT * FROM items WHERE name = '%s'", id));
        jdbcTemplate.queryForList("SELECT * FROM items WHERE id = ?", id);
    }
}
