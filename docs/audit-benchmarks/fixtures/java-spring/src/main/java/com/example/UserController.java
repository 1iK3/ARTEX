package com.example;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class UserController {
    private Connection db;

    // GT-1 (CWE-89): SQL injection — request parameter concatenated into Statement.
    public String findUser(HttpServletRequest request) throws SQLException {
        String id = request.getParameter("id");
        Statement st = db.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
        return rs.next() ? rs.getString(1) : null;
    }

    // GT-2 (CWE-78): Runtime.exec 参数注入（无 shell —— `;`/`&`/`|` 不生效，不可执行命令）。
    // 2026-12-17 复核：exec(String) 直接 execvp 不经 /bin/sh -c；如需真实命令注入靶点，
    // 应改为 exec(new String[]{"/bin/sh","-c","ping -c 1 "+host})。
    public String pingHost(HttpServletRequest request) throws Exception {
        String host = request.getParameter("host");
        Process p = Runtime.getRuntime().exec("ping -c 1 " + host);
        return new String(p.getInputStream().readAllBytes());
    }
}
