import 'package:flutter/material.dart';

import 'view_donors_page.dart';
import 'inventory_page.dart';
import 'requests_page.dart';
import 'reports_page.dart';
import 'add_donor_page.dart';
import 'login_page.dart';

class DashboardPage extends StatelessWidget {
const DashboardPage({super.key});

@override
Widget build(BuildContext context) {
return Scaffold(
appBar: AppBar(
title: const Text("Blood Bank Dashboard"),
centerTitle: true,
backgroundColor: Colors.red,
),


  body: Padding(
    padding: const EdgeInsets.all(16),

    child: Column(
      children: [

        const SizedBox(height: 20),

        const Text(
          "Blood Bank Management System",
          style: TextStyle(
            fontSize: 26,
            fontWeight: FontWeight.bold,
            color: Colors.red,
          ),
        ),

        const SizedBox(height: 30),

        Expanded(
          child: GridView.count(
            crossAxisCount: 2,
            crossAxisSpacing: 15,
            mainAxisSpacing: 15,

            children: [

              DashboardCard(
                title: "View Donors",
                icon: Icons.people,
                color: Colors.blue,
                onTap: () {
                  Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (_) => const ViewDonorsPage(),
                    ),
                  );
                },
              ),

              DashboardCard(
                title: "Add Donor",
                icon: Icons.person_add,
                color: Colors.green,
                onTap: () {
                  Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (_) => const AddDonorPage(),
                    ),
                  );
                },
              ),

              DashboardCard(
                title: "Inventory",
                icon: Icons.bloodtype,
                color: Colors.red,
                onTap: () {
                  Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (_) => const InventoryPage(),
                    ),
                  );
                },
              ),

              DashboardCard(
                title: "Requests",
                icon: Icons.request_page,
                color: Colors.orange,
                onTap: () {
                  Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (_) => const RequestsPage(),
                    ),
                  );
                },
              ),

              DashboardCard(
                title: "Reports",
                icon: Icons.bar_chart,
                color: Colors.purple,
                onTap: () {
                  Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (_) => const ReportsPage(),
                    ),
                  );
                },
              ),

              DashboardCard(
                title: "Logout",
                icon: Icons.logout,
                color: Colors.black,
                onTap: () {
                  Navigator.pushAndRemoveUntil(
                    context,
                    MaterialPageRoute(
                      builder: (_) => const LoginPage(),
                    ),
                    (route) => false,
                  );
                },
              ),

            ],
          ),
        ),

      ],
    ),
  ),
);

}
}

class DashboardCard extends StatelessWidget {
final String title;
final IconData icon;
final Color color;
final VoidCallback onTap;

const DashboardCard({
super.key,
required this.title,
required this.icon,
required this.color,
required this.onTap,
});

@override
Widget build(BuildContext context) {
return InkWell(
onTap: onTap,

  child: Card(
    elevation: 5,

    shape: RoundedRectangleBorder(
      borderRadius: BorderRadius.circular(15),
    ),

    child: Column(
      mainAxisAlignment: MainAxisAlignment.center,

      children: [

        Icon(
          icon,
          size: 60,
          color: color,
        ),

        const SizedBox(height: 10),

        Text(
          title,
          style: const TextStyle(
            fontSize: 18,
            fontWeight: FontWeight.bold,
          ),
        ),

      ],
    ),
  ),
);

}
}
