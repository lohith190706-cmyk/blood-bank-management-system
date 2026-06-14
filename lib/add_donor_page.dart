import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

class AddDonorPage extends StatefulWidget {
  const AddDonorPage({super.key});

  @override
  State<AddDonorPage> createState() => _AddDonorPageState();
}

class _AddDonorPageState extends State<AddDonorPage> {
  final nameController = TextEditingController();
  final ageController = TextEditingController();
  final genderController = TextEditingController();
  final bloodGroupController = TextEditingController();
  final phoneController = TextEditingController();
  final addressController = TextEditingController();
  final dateController = TextEditingController();

  Future<void> addDonor() async {
    final response = await http.post(
      Uri.parse("http://192.168.31.153:5000/add_donor"),
      headers: {"Content-Type": "application/json"},
      body: jsonEncode({
        "name": nameController.text,
        "age": int.parse(ageController.text),
        "gender": genderController.text,
        "blood_group": bloodGroupController.text,
        "phone": phoneController.text,
        "address": addressController.text,
        "last_donation_date": dateController.text,
      }),
    );

    if (response.statusCode == 200) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text("Donor Added Successfully")),
      );

      nameController.clear();
      ageController.clear();
      genderController.clear();
      bloodGroupController.clear();
      phoneController.clear();
      addressController.clear();
      dateController.clear();
    }
  }

  Widget buildField(
      TextEditingController controller,
      String label,
      ) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: TextField(
        controller: controller,
        decoration: InputDecoration(
          labelText: label,
          border: const OutlineInputBorder(),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text("Add Donor"),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Column(
          children: [

            buildField(nameController, "Name"),
            buildField(ageController, "Age"),
            buildField(genderController, "Gender"),
            buildField(bloodGroupController, "Blood Group"),
            buildField(phoneController, "Phone"),
            buildField(addressController, "Address"),
            buildField(dateController, "Last Donation Date (YYYY-MM-DD)"),

            const SizedBox(height: 20),

            ElevatedButton(
              onPressed: addDonor,
              child: const Text("Add Donor"),
            )
          ],
        ),
      ),
    );
  }
}