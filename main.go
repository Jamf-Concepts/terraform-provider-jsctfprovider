// Copyright 2025, Jamf Software LLC.
package main

import (
	"fmt"
	"jsctfprovider/endpoints/admin"
	"jsctfprovider/endpoints/activationprofiles"
	"jsctfprovider/endpoints/blockpages"
	entraidp "jsctfprovider/endpoints/entra_idp"
	"jsctfprovider/endpoints/categories"
	"jsctfprovider/endpoints/groups"
	"jsctfprovider/endpoints/groupedgws"
	"jsctfprovider/endpoints/hostnamemapping"
	"jsctfprovider/endpoints/idp"
	pagapptemplates "jsctfprovider/endpoints/pag_apptemplates"
	pagvpnroutes "jsctfprovider/endpoints/pag_vpnroutes"
	pagztnaapp "jsctfprovider/endpoints/pag_ztna_app"
	physicalaccess "jsctfprovider/endpoints/physical_access"
	"jsctfprovider/endpoints/routes"
	"jsctfprovider/endpoints/securepolicy"
	ztnaapp "jsctfprovider/endpoints/ztna_app"
	"jsctfprovider/endpoints/uemc"
	"jsctfprovider/endpoints/ztna"
	"jsctfprovider/internal/auth"
	"log"
	"os"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/plugin"
)

// Run "go generate" to format example terraform files and generate the docs for the registry/website

// If you do not have terraform installed, you can remove the formatting command, but its suggested to
// ensure the documentation is formatted properly.
//go:generate terraform fmt -recursive ./examples/

// Run the docs generation tool, check its repository for more information on how it works and how docs
// can be customized.
//go:generate go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs generate --provider-name jsc

var (
	DomainName        string
	Username          string
	Password          string
	Customerid        string
	Applicationid     string
	Applicationsecret string
)

func main() {

	log.SetFlags(log.Flags() &^ (log.Ldate | log.Ltime))

	// Create a new plugin with a specific provider
	plugin.Serve(&plugin.ServeOpts{
		ProviderFunc: func() *schema.Provider {
			return &schema.Provider{
				Schema: map[string]*schema.Schema{
					"domain_name": {
						Type:        schema.TypeString,
						Optional:    true,
						Default:     "radar.wandera.com",
						Description: "The JSC domain.",
					},
					"username": {
						Type:        schema.TypeString,
						Optional:    true,
						Description: "The JSC username used for authentication. Must be local account - SSO or SAML not supported.",
					},
					"password": {
						Type:        schema.TypeString,
						Optional:    true,
						Sensitive:   true,
						Description: "The JSC password used for authentication.",
					},
					"customerid": {
						Type:        schema.TypeString,
						Optional:    true,
						Default:     "empty",
						Description: "The optional customerID. If not provided, the provider will attempt to discover.",
					},
					"applicationid": {
						Type:        schema.TypeString,
						Optional:    true,
						Description: "The optional applicationid. Required for PAG resource types.",
					},
					"applicationsecret": {
						Type:        schema.TypeString,
						Optional:    true,
						Sensitive:   true,
						Description: "The optional applicationsecret. Required for PAG resource types.",
					},
				},
				// Define the resources that this provider manages
				ResourcesMap: map[string]*schema.Resource{
					"jsc_admin":           admin.ResourceAdmin(),
					"jsc_oktaidp":         idp.ResourceOktaIdp(),
					"jsc_entra_idp":       entraidp.ResourceEntraIdp(),
					"jsc_uemc":            deprecate(uemc.ResourceUEMC(), "jamfplatform_security_cloud_uem_connect", "resource"),
					"jsc_blockpage":       blockpages.ResourceBlockPage(),
					"jsc_ztna":            deprecate(ztna.Resourceztna(), "jamfplatform_security_cloud_ztna_app", "resource"),
					"jsc_ap":              deprecate(activationprofiles.ResourceActivationProfile(), "jamfplatform_security_cloud_activation_profile", "resource"),
					"jsc_hostnamemapping": deprecate(hostnamemapping.ResourceHostnameMapping(), "jamfplatform_security_cloud_dns_hostname_mappings", "resource", "The replacement manages the tenant's entire set of mappings in one resource, so consolidate all jsc_hostnamemapping resources into a single instance."),
					"jsc_pag_ztnaapp":     deprecate(pagztnaapp.ResourcePAGZTNAApp(), "jamfplatform_security_cloud_ztna_app", "resource"),
					"jsc_access_policy":   deprecate(ztnaapp.ResourceZTNAApp(), "jamfplatform_security_cloud_ztna_app", "resource"),
					"jsc_swiftconnect":    physicalaccess.ResourceSwiftConnect(),
					"jsc_secure_policy":   securepolicy.ResourceSecurePolicy(),
				},
				// Define the datasources
				DataSourcesMap: map[string]*schema.Resource{
					"jsc_routes":              deprecate(routes.DataSourceRoutes(), "jamfplatform_security_cloud_ztna_shared_gateways (or jamfplatform_security_cloud_ztna_gateways for dedicated gateways)", "data source"),
					"jsc_groupedgws":          deprecate(groupedgws.DataSourceGroupedGWs(), "jamfplatform_security_cloud_ztna_grouped_gateways", "data source"),
					"jsc_pag_vpnroutes":       deprecate(pagvpnroutes.DataSourcePAGVPNRoutes(), "jamfplatform_security_cloud_ztna_shared_gateways", "data source"),
					"jsc_pag_apptemplates":    deprecate(pagapptemplates.DataSourcePAGAppTemplates(), "jamfplatform_security_cloud_ztna_predefined_apps", "data source"),
					"jsc_pag_ztnaapp":         deprecate(pagztnaapp.DataSourcePAGZTNAApp(), "jamfplatform_security_cloud_ztna_apps", "data source"),
					"jsc_categories":          deprecate(categories.DataSourceCategories(), "jamfplatform_security_cloud_content_categories", "data source"),
					"jsc_groups":              deprecate(groups.DataSourceGroups(), "jamfplatform_security_cloud_device_groups", "data source"),
					"jsc_hostnamemapping":     deprecate(hostnamemapping.DataSourceHostnameMapping(), "jamfplatform_security_cloud_dns_hostname_mappings", "data source"),
					"jsc_hostnamemappings":    deprecate(hostnamemapping.DataSourceHostnameMappings(), "jamfplatform_security_cloud_dns_hostname_mappings", "data source"),
					"jsc_idp_connection":      idp.DataSourceIdpConnection(),
					"jsc_entra_idps":          entraidp.DataSourceEntraIdps(),
					"jsc_access_policies":     deprecate(ztnaapp.DataSourceAccessPolicies(), "jamfplatform_security_cloud_ztna_apps", "data source"),
					"jsc_app_template":        deprecate(ztnaapp.DataSourceAppTemplate(), "jamfplatform_security_cloud_ztna_predefined_apps", "data source"),
					"jsc_activation_profiles": activationprofiles.DataSourceActivationProfiles(),
				},
				ConfigureFunc: providerConfigure,
			}

		},
	})

}

func providerConfigure(d *schema.ResourceData) (interface{}, error) {
	// Read the domain_name field from the configuration and assign it to domainName
	DomainName = d.Get("domain_name").(string)

	errStore := auth.StoreRadarAuthVars(DomainName)
	if errStore != nil {
		return nil, errStore
	}

	// Assign username and password from configuration
	Username = d.Get("username").(string)
	Password = d.Get("password").(string)
	Customerid = d.Get("customerid").(string)
	Applicationid = d.Get("applicationid").(string)
	Applicationsecret = d.Get("applicationsecret").(string)

	if Username != "" { //prep work for other auth methods
		err := auth.AuthenticateRadarAPI(DomainName, Username, Password, Customerid)
		if err != nil {
			return nil, err
		}
	}
	if Applicationid != "" { //do we have the PAG auth model?
		err := auth.AuthenticatePAG(Applicationid, Applicationsecret)
		if err != nil {
			return nil, err
		}
	}

	return nil, nil
}

// GetClientPassword retrieves the 'password' value from the Terraform configuration.
// If it's not present in the configuration, it attempts to fetch it from the JSC_PASSWORD environment variable.
func GetClientPassword(d *schema.ResourceData) (string, error) {
	password := d.Get("password").(string)
	if password == "" {
		password = os.Getenv("JSC_PASSWORD")
		if password == "" {
			return "", fmt.Errorf("password must be provided either as an environment variable (JSC_PASSWORD) or in the Terraform configuration")
		}
	}
	return password, nil
}

// deprecate marks r as deprecated in favour of the equivalent in the jamf/jamfplatform provider.
func deprecate(r *schema.Resource, replacement, kind string, notes ...string) *schema.Resource {
	r.DeprecationMessage = fmt.Sprintf(
		"This %s is deprecated and will be removed in a future release. "+
			"Use the %s %s in the jamf/jamfplatform provider instead "+
			"(https://registry.terraform.io/providers/jamf/jamfplatform/latest/docs).",
		kind, kind, replacement)
	for _, n := range notes {
		r.DeprecationMessage += " " + n
	}
	return r
}
