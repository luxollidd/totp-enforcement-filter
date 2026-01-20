package org.joget.plugin.directory;

import java.io.IOException;
import java.util.HashSet;
import java.util.Set;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.joget.apps.app.service.AppUtil;
import org.joget.apps.app.model.PluginWebFilterAbstract;
import org.joget.commons.util.LogUtil;
import org.joget.directory.dao.UserMetaDataDao;
import org.joget.directory.model.UserMetaData;
import org.joget.workflow.model.service.WorkflowUserManager;

public class TotpEnforcementFilter extends PluginWebFilterAbstract {

    private Set<String> excludeUrls;

    @Override
    public String getName() {
        return "TOTP Enforcement Filter";
    }

    @Override
    public String getVersion() {
        return "1.0.0";
    }

    @Override
    public String getDescription() {
        return "Enforces TOTP setup for logged-in users";
    }

    @Override
    public String[] getUrlPatterns() {
        // Apply to all web URL patterns.
        // Note: The filter logic itself handles exclusions.
        return new String[] { "/web/*" };
    }

    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
        super.init(filterConfig);
        excludeUrls = new HashSet<String>();
        // Add default exclusions
        excludeUrls.add("/web/login");
        excludeUrls.add("/web/ulogin"); // Unified login
        excludeUrls.add("/j_spring_security_check");
        excludeUrls.add("/j_spring_security_logout");

        // Exclude the TOTP setup URLs from the TotpMfaAuthenticator
        // The URL structure is typically /web/json/plugin/{className}/service
        excludeUrls.add("/web/json/plugin/org.joget.plugin.directory.TotpMfaAuthenticator/service");
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;
        String requestPath = httpRequest.getServletPath()
                + (httpRequest.getPathInfo() != null ? httpRequest.getPathInfo() : "");

        // 1. Check exclusions first to avoid unnecessary processing
        if (isExcluded(requestPath)) {
            chain.doFilter(request, response);
            return;
        }

        // Also skip static resources if the filter is mapped to /*
        if (requestPath.startsWith("/css/") || requestPath.startsWith("/js/") || requestPath.startsWith("/images/")) {
            chain.doFilter(request, response);
            return;
        }

        try {
            // 2. Check if user is logged in
            WorkflowUserManager wum = (WorkflowUserManager) AppUtil.getApplicationContext()
                    .getBean("workflowUserManager");
            if (!wum.isCurrentUserAnonymous()) {
                String username = wum.getCurrentUsername();

                // 3. Check for TOTP secret in dir_user_meta
                UserMetaDataDao dao = (UserMetaDataDao) AppUtil.getApplicationContext().getBean("userMetaDataDao");
                UserMetaData data = dao.getUserMetaData(username, "TOTP_SECRET");

                if (data == null || data.getValue() == null || data.getValue().isEmpty()) {
                    // 4. Redirect to OTP setup if missing
                    // Construct the full redirect URL
                    String contextPath = httpRequest.getContextPath();
                    String otpSetupUrl = contextPath
                            + "/web/json/plugin/org.joget.plugin.directory.TotpMfaAuthenticator/service?a=etotp";

                    httpResponse.sendRedirect(otpSetupUrl);
                    return; // Stop the chain
                }
            }
        } catch (Exception e) {
            LogUtil.error(getClass().getName(), e, "Error in TotpEnforcementFilter");
        }

        chain.doFilter(request, response);
    }

    private boolean isExcluded(String path) {
        for (String exclude : excludeUrls) {
            if (path.startsWith(exclude)) {
                return true;
            }
        }
        return false;
    }
}
