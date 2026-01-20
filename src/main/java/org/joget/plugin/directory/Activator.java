package org.joget.plugin.directory;

import org.osgi.framework.BundleActivator;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;

import java.util.ArrayList;
import java.util.Collection;

public class Activator implements BundleActivator {

    protected Collection<ServiceRegistration> registrationList;

    public void start(BundleContext context) {
        registrationList = new ArrayList<ServiceRegistration>();

        // Register plugin here
        registrationList
                .add(context.registerService(TotpEnforcementFilter.class.getName(), new TotpEnforcementFilter(), null));
    }

    public void stop(BundleContext context) {
        if (registrationList != null) {
            for (ServiceRegistration registration : registrationList) {
                registration.unregister();
            }
        }
    }
}
