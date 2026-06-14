import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

class SearchDonorPage extends StatefulWidget {
  const SearchDonorPage({super.key});

  @override
  State<SearchDonorPage> createState() => _SearchDonorPageState();
}

class _SearchDonorPageState extends State<SearchDonorPage> {

  final bloodGroupController = TextEditingController();

  List donors = [];

  Future<void> searchDonor() async {

    final response = await http.get(
      Uri.parse(
        "http://127.0.0.1:5000/search_donor/${bloodGroupController.text}",
      ),
    );

    setState(() {
      donors = jsonDecode(response.body);
    });
  }

  @override
  Widget build(BuildContext context) {

    return Scaffold(

      appBar: AppBar(
        title: const Text("Search Donor"),
      ),

      body: Padding(

        padding: const EdgeInsets.all(20),

        child: Column(

          children: [

            TextField(
              controller: bloodGroupController,
              decoration: const InputDecoration(
                labelText: "Enter Blood Group",
                border: OutlineInputBorder(),
              ),
            ),

            const SizedBox(height: 10),

            ElevatedButton(
              onPressed: searchDonor,
              child: const Text("Search"),
            ),

            const SizedBox(height: 20),

            Expanded(
              child: ListView.builder(

                itemCount: donors.length,

                itemBuilder: (context,index){

                  final donor = donors[index];

                  return Card(

                    child: ListTile(

                      leading: const Icon(
                        Icons.person,
                      ),

                      title: Text(
                        donor["name"].toString(),
                      ),

                      subtitle: Text(
                        "Blood Group: ${donor["blood_group"]}",
                      ),

                    ),

                  );

                },

              ),
            )

          ],

        ),

      ),

    );

  }

}