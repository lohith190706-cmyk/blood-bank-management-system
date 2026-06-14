import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

class ReportsPage extends StatefulWidget {
  const ReportsPage({super.key});

  @override
  State<ReportsPage> createState() => _ReportsPageState();
}

class _ReportsPageState extends State<ReportsPage> {
  Map report = {};
  bool loading = true;

  @override
  void initState() {
    super.initState();
    fetchReport();
  }

  Future<void> fetchReport() async {
    final response = await http.get(
      Uri.parse("http://192.168.31.153:5000/reports"),
    );

    setState(() {
      report = json.decode(response.body);
      loading = false;
    });
  }

  Widget reportCard(String title, String value, IconData icon) {
    return Card(
      elevation: 5,
      child: ListTile(
        leading: Icon(icon, size: 40),
        title: Text(title),
        subtitle: Text(
          value,
          style: const TextStyle(
            fontSize: 22,
            fontWeight: FontWeight.bold,
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text("Reports"),
      ),
      body: loading
          ? const Center(child: CircularProgressIndicator())
          : Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                children: [
                  reportCard(
                    "Total Donors",
                    report["total_donors"].toString(),
                    Icons.people,
                  ),
                  reportCard(
                    "Total Requests",
                    report["total_requests"].toString(),
                    Icons.request_page,
                  ),
                  reportCard(
                    "Total Blood Units",
                    report["total_units"].toString(),
                    Icons.bloodtype,
                  ),
                ],
              ),
            ),
    );
  }
}