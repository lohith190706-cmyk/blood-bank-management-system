import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

class InventoryPage extends StatefulWidget {
  const InventoryPage({super.key});

  @override
  State<InventoryPage> createState() => _InventoryPageState();
}

class _InventoryPageState extends State<InventoryPage> {
  List inventory = [];
  bool loading = true;

  @override
  void initState() {
    super.initState();
    fetchInventory();
  }

  Future<void> fetchInventory() async {
    final response = await http.get(
      Uri.parse("http://192.168.31.153:5000/inventory"),
    );

    setState(() {
      inventory = jsonDecode(response.body);
      loading = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text("Blood Inventory"),
        backgroundColor: Colors.red,
      ),
      body: loading
          ? const Center(
              child: CircularProgressIndicator(),
            )
          : ListView.builder(
              itemCount: inventory.length,
              itemBuilder: (context, index) {
                final item = inventory[index];

                return Card(
                  margin: const EdgeInsets.all(10),
                  child: ListTile(
                    leading: const Icon(
                      Icons.bloodtype,
                      color: Colors.red,
                    ),
                    title: Text(
                      item['blood_group'].toString(),
                    ),
                    subtitle: Text(
                      "Units Available: ${item['units_available']}",
                    ),
                  ),
                );
              },
            ),
    );
  }
}