// This is your main execution file. It contains the logic to authenticate
// with AWS and modify the firewall (Security Group) rules.

package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	// AWS SDK v2 packages
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func main() {
	// 1. Setup Command Line Arguments (Flags)
	// This allows us to pass variables when we run the script, making it reusable.
	sgID := flag.String("sg", "", "The ID of the AWS Security Group (e.g., sg-01234abcd)")
	targetIP := flag.String("ip", "", "The specific IP address to allow DNS traffic from (e.g., 203.0.113.50)")
	region := flag.String("region", "", "The AWS Region where the SG exists (e.g., us-east-1) - optional")
	action := flag.String("action", "add", "Action to perform: 'add' (open pinhole) or 'remove' (close pinhole)")
	flag.Parse()

	// Validate that the user actually provided the required flags
	if *sgID == "" || *targetIP == "" {
		log.Fatal("Error: Missing arguments. You must provide both -sg and -ip.\nExample: go run main.go -sg \"sg-12345\" -ip \"1.2.3.4\" -region \"us-east-1\"")
	}

	// 2. Load AWS Configuration
	// This automatically looks for the credentials you set up using `aws configure`
	var cfg aws.Config
	var err error

	if *region != "" {
		// If user provided a region flag, force the SDK to use it
		cfg, err = config.LoadDefaultConfig(context.TODO(), config.WithRegion(*region))
	} else {
		// Otherwise, use the default from `aws configure`
		cfg, err = config.LoadDefaultConfig(context.TODO())
	}

	if err != nil {
		log.Fatalf("Unable to load AWS SDK config: %v", err)
	}

	// Create an EC2 client using our configuration
	client := ec2.NewFromConfig(cfg)

	// 3. Format the IP Address
	// In AWS, IP rules must be in CIDR notation.
	// Appending "/32" ensures this pinhole is exactly one IP wide.
	cidrIP := *targetIP + "/32"

	fmt.Printf("Attempting to %s DNS pinhole for %s on %s...\n", *action, cidrIP, *sgID)

	// 4. Construct the Firewall Rule Request
	input := &ec2.AuthorizeSecurityGroupIngressInput{
		GroupId: aws.String(*sgID),
		IpPermissions: []types.IpPermission{
			{
				IpProtocol: aws.String("udp"), // DNS operates primarily over UDP
				FromPort:   aws.Int32(53),     // Standard DNS port
				ToPort:     aws.Int32(53),
				IpRanges: []types.IpRange{
					{
						CidrIp:      aws.String(cidrIP),
						Description: aws.String("Automated DNS Pinhole - Created via Go SDK"),
					},
				},
			},
		},
	}

	// 5. Execute the Request against AWS based on the action flag
	if *action == "add" {
		_, err = client.AuthorizeSecurityGroupIngress(context.TODO(), input)
		if err != nil {
			log.Fatalf("Failed to open DNS pinhole: %v", err)
		}
		fmt.Println("Success! The DNS pinhole has been successfully opened.")

	} else if *action == "remove" {
		// To remove a rule, we use RevokeSecurityGroupIngress
		revokeInput := &ec2.RevokeSecurityGroupIngressInput{
			GroupId:       input.GroupId,
			IpPermissions: input.IpPermissions,
		}
		_, err = client.RevokeSecurityGroupIngress(context.TODO(), revokeInput)
		if err != nil {
			log.Fatalf("Failed to close DNS pinhole: %v", err)
		}
		fmt.Println("Success! The DNS pinhole has been successfully closed and removed.")

	} else {
		log.Fatalf("Invalid action: %s. Please use '-action add' or '-action remove'.", *action)
	}
}
