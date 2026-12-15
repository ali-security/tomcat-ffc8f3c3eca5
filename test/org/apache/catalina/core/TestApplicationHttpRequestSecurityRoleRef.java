/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.core;

import java.io.IOException;
import java.util.Collections;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.realm.GenericPrincipal;
import org.apache.catalina.realm.NullRealm;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.catalina.valves.ValveBase;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * CVE-2026-106012: isUserInRole() during a RequestDispatcher include/forward must use the security-role-ref mappings
 * of the dispatch target, not those of the Servlet the request was originally mapped to.
 */
public class TestApplicationHttpRequestSecurityRoleRef extends TomcatBaseTest {

    private static final String REAL_ROLE = "admin";
    private static final String ALIAS = "alias";


    @Test
    public void testForwardTargetRoleRefGranted() throws Exception {
        // Target defines alias -> admin, source does not
        Assert.assertEquals("true", doTest("forward", false, true));
    }


    @Test
    public void testIncludeTargetRoleRefGranted() throws Exception {
        Assert.assertEquals("true", doTest("include", false, true));
    }


    @Test
    public void testForwardSourceRoleRefNotApplied() throws Exception {
        // Source defines alias -> admin, target does not: target must not be granted the alias
        Assert.assertEquals("false", doTest("forward", true, false));
    }


    @Test
    public void testIncludeSourceRoleRefNotApplied() throws Exception {
        Assert.assertEquals("false", doTest("include", true, false));
    }


    private String doTest(String mode, boolean sourceRef, boolean targetRef) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", null);
        ctx.setRealm(new NullRealm());
        ctx.getPipeline().addValve(new PrincipalValve());

        Wrapper source = Tomcat.addServlet(ctx, "source", new DispatchingServlet(mode));
        ctx.addServletMappingDecoded("/source", "source");
        if (sourceRef) {
            source.addSecurityReference(ALIAS, REAL_ROLE);
        }

        Wrapper target = Tomcat.addServlet(ctx, "target", new RoleCheckServlet());
        ctx.addServletMappingDecoded("/target", "target");
        if (targetRef) {
            target.addSecurityReference(ALIAS, REAL_ROLE);
        }

        tomcat.start();

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/source", bc, null);
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        return bc.toString().trim();
    }


    private static class PrincipalValve extends ValveBase {

        PrincipalValve() {
            super(true);
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            request.setUserPrincipal(
                    new GenericPrincipal("user", null, Collections.singletonList(REAL_ROLE)));
            getNext().invoke(request, response);
        }
    }


    private static class DispatchingServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final String mode;

        DispatchingServlet(String mode) {
            this.mode = mode;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            resp.setContentType("text/plain");
            if ("forward".equals(mode)) {
                req.getRequestDispatcher("/target").forward(req, resp);
            } else {
                req.getRequestDispatcher("/target").include(req, resp);
            }
        }
    }


    private static class RoleCheckServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            resp.setContentType("text/plain");
            resp.getWriter().print(Boolean.toString(req.isUserInRole(ALIAS)));
        }
    }
}
