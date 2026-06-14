import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

class ViewDonorsPage extends StatefulWidget {
  const ViewDonorsPage({super.key});

  @override
  State<ViewDonorsPage> createState() => _ViewDonorsPageState();
}

class _ViewDonorsPageState extends State<ViewDonorsPage> {
  List donors = [];
  bool loading = true;

  @override
  void initState() {
    super.initState();
    fetchDonors();
  }

  Future<void> fetchDonors() async {
    try {
      final response = await http.get(
        Uri.parse('http://192.168.31.153:5000/donors'),
      );

      if (response.statusCode == 200) {
        setState(() {
          donors = jsonDecode(response.body);
          loading = false;
        });
      }
    } catch (e) {
      print(e);
      setState(() {
        loading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text("View Donors"),
        backgroundColor: Colors.red,
      ),
      body: loading
          ? const Center(
              child: CircularProgressIndicator(),
            )
          : donors.isEmpty
              ? const Center(
                  child: Text(
                    "No Donors Found",
                    style: TextStyle(fontSize: 18),
                  ),
                )
              : ListView.builder(
                  itemCount: donors.length,
                  itemBuilder: (context, index) {
                    var donor = donors[index];

                    return Card(
                      margin: const EdgeInsets.all(10),
                      elevation: 4,
                      child: Padding(
                        padding: const EdgeInsets.all(12),
                        child: Column(
                          crossAxisAlignment:
                              CrossAxisAlignment.start,
                          children: [
                            Text(
                              donor["name"].toString(),
                              style: const TextStyle(
                                fontSize: 20,
                                fontWeight: FontWeight.bold,
                              ),
                            ),

                            const SizedBox(height: 8),

                            Text(
                                "Blood Group: ${donor["blood_group"]}"),

                            Text("Age: ${donor["age"]}"),

                            Text("Gender: ${donor["gender"]}"),

                            Text("Phone: ${donor["phone"]}"),

                            Text(
                                "Address: ${donor["address"]}"),

                            Text(
                                "Last Donation: ${donor["last_donation_date"]}"),
                          ],
                        ),
                      ),
                    );
                  },
                ),
    );
  }
}